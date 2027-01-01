/**
 * ArgusWorkflowRunner — Runs assessment workflows through the planner/executor.
 *
 * This is the single entry point for all assessment executions, whether
 * triggered by an explicit /assess (or /recon, /blitz) slash command, CLI, or API.
 *
 * Supports progress streaming via onProgress callback for live TUI updates.
 * Engagement creation happens here, not in the caller.
 */

import { WorkflowRegistry } from "./workflows/registry"
import { ToolRegistry } from "./workflows/tool-registry"
import { WorkflowPlanner, MAX_REPLANS, LLM_MAX_REPLANS } from "./planner/planner"
import { InProcessExecutor } from "./planner/executor"
import * as Log from "@opencode-ai/core/util/log"
import { WorkersBridge } from "./bridge/mcp-client"
import type { ToolResult } from "./bridge/types"
import {
  isAuthoritativeVerification,
  parseVerificationResult,
  type VerificationResult as ContractVerificationResult,
} from "./bridge/verification-contract"
import { EngagementStore } from "./engagement/store"
import type { IEngagementStore } from "./engagement/types"
import { CredentialStore, type CredentialEntry } from "./engagement/credentials"
import { ConfidenceEngine } from "./engagement/confidence"
import { selectVerificationCandidates } from "./engagement/verification-candidates"
import { goalConclusionForFinding, goalLedgerForFindings, verificationAccounting } from "./engagement/goal-conclusion"
import { decideRunOutcome } from "./engagement/completion-gate"
import {
  createDegradationEntry,
  degradationString,
  isCriticalDegradation,
  type DegradationEntry,
} from "./engagement/degradation-ledger"
import { mergeFinding } from "./engagement/finding-identity"
import { resolveFeatureFlags, Feature, isAutonomousMode } from "./config/feature-flags"
import { ConfigLoader } from "./config/loader"
import { EvidenceCollector } from "./evidence/collector"
import { StoragePaths } from "./storage/paths"
import { detectTargetType, detectAuthState } from "./planner/strategy"
import { reportInternalFailure } from "./self-maintenance"
import { synthesizeHypotheses } from "./planner/replan-rules"
import { collectSkillIds } from "./skills/planner-bridge"
import { asTaskStore, type AssessmentTask, type ITaskStore } from "./orchestration/types"
import { validateRecommendation, type TaskRecommendation } from "./orchestration/recommendations"
import { isTerminalEngagementStatus } from "./engagement/lifecycle"
import {
  admitDynamicTasks,
  createPhaseTask,
  ensurePhaseTasks,
  forceTaskStatus,
  queueTaskForExecution,
  reconcileInterruptedTasks,
  syncPhaseTaskPriorities,
  taskEvidenceFromFindings,
  evidenceRefs,
} from "./orchestration/runtime"
import { beginTaskExecution, completeTaskExecution } from "./orchestration/ledger"
import { reconcileTaskLedgersAtRunStart } from "./orchestration/ledger-reconciliation"
import { classifyFailure, decideRecovery } from "./orchestration/failure"
import { evaluateCompletionContract, summarizeTaskOutcomes, type TaskEvidenceRecord } from "./orchestration/completion"
import { selectSchedulableTasks, type ScheduleConstraints } from "./orchestration/scheduler"
import { acquireEngagementLease, type EngagementLease } from "./orchestration/ownership"
/**
 * One cheap HEAD/GET to prove the target answers before a probe-heavy phase.
 * Any response (even 4xx/5xx) counts as alive — only transport failure fails.
 * Bounded by `timeoutMs`; never throws.
 */
function resolveTaskWallClockMs(): number {
  const raw = process.env.ARGUS_TASK_WALL_CLOCK_MS
  if (raw === undefined || raw === "") return 1_800_000
  const n = Number(raw)
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : 1_800_000
}

function resolveTaskMaxTotalAttempts(): number {
  const raw = process.env.ARGUS_TASK_MAX_TOTAL_ATTEMPTS
  if (raw === undefined || raw === "") return 4
  const n = Number(raw)
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : 4
}

function isTaskDeadlineError(message: string): boolean {
  return /wall-clock deadline/i.test(message)
}

async function targetResponds(target: string, timeoutMs: number): Promise<boolean> {
  const ctrl = new AbortController()
  const timer = setTimeout(() => ctrl.abort(), timeoutMs)
  try {
    await fetch(target, { method: "HEAD", redirect: "manual", signal: ctrl.signal })
    return true
  } catch {
    try {
      await fetch(target, { redirect: "manual", signal: ctrl.signal })
      return true
    } catch {
      return false
    }
  } finally {
    clearTimeout(timer)
  }
}
import { join, resolve } from "path"
import { Capability, guessCapability } from "./planner/capabilities"
import type { NormalizedFinding, VerificationResult, EvidencePackage } from "./shared/types"
import { Confidence, ProofStatus, Severity } from "./shared/types"
import type { PhaseRecord } from "./engagement/types"
import {
  buildCheckpoint,
  type CheckpointActionProvenance,
  type CheckpointBudgetUsage,
  type CheckpointProvenanceAction,
  type CheckpointWorkerBudget,
} from "./engagement/checkpoint"
import type { WorkerBudgetStatus } from "./bridge/mcp-client"
import { VerificationRunner } from "./browser/verifiers/runner"
import { openManagedBrowser } from "./browser/engagement-egress"
import { scopeEntriesFor } from "./browser/scope-guard"
import { browserProofFrom, verificationResultFrom } from "./browser/proof"
import type { BrowserProof } from "./browser/proof"
import type { VerifierResult } from "./browser/types"
import { verificationContractFor } from "./browser/contracts"
import { StoredXSSVerifier } from "./browser/verifiers/xss"
import { XssProbeError } from "./browser/verifiers/xss-probe"
import { XssPlanError, xssInjectionPointForFinding } from "./browser/verifiers/xss-plan"
import type { XssDiscovery } from "./browser/verifiers/xss-plan"
import { BOLAVerifier } from "./browser/verifiers/bola"
import {
  ObjectAccessPlanError,
  discoveredResourceForFinding,
  objectAccessPlan,
} from "./browser/bola-plan"
import {
  loadObjectMap,
  mappedObjectForEndpoint,
  resourceFromMappedObject,
} from "./security/object-map"
import { PrivilegeEscalationVerifier } from "./browser/verifiers/priv-esc"
import { SSRFVerifier } from "./browser/verifiers/ssrf"
import { LFIVerifier } from "./browser/verifiers/lfi"
import { JWTVerifier } from "./browser/verifiers/jwt"
import { SecretsExposureVerifier } from "./browser/verifiers/secrets"
import type { ProgressEvent } from "./shared/progress"
import type { PlannerContext } from "./planner/types"
import { handleProgressEvent } from "./tui/scan-store"
import type { CacheMode } from "./bridge/types"
import { PROJECT_ROOT, MCP_WORKER_PATH } from "./shared/path"
import { getTargetValidator } from "./shared/target-validator"

interface PlannedPhaseProvenance {
  source: CheckpointActionProvenance["source"]
  reason: string
  by: string
}

type CheckpointActionDetail = NonNullable<Parameters<typeof buildCheckpoint>[0]["actionDetails"]>[string]

type BudgetStatusBridge = Pick<WorkersBridge, "budgetStatus">

/** Normalize a planned or replanned phase into its checkpoint authorship record. */
function plannedPhaseProvenance(
  phase: import("./planner/types").PhaseExecutionRequest,
  kind: "plan" | "replan",
): PlannedPhaseProvenance {
  if (kind === "plan") {
    const capabilities = phase.requiredCapabilities.join(", ") || "no capabilities"
    return {
      source: "plan",
      reason: `Approved ${phase.name} with ${capabilities}`,
      by: "local-operator",
    }
  }
  const replan = phase.config.replan as Partial<PlannedPhaseProvenance> | undefined
  if (
    replan &&
    (replan.source === "replan-rule" || replan.source === "replan-llm" || replan.source === "replan-chain" || replan.source === "replan-hypothesis") &&
    typeof replan.reason === "string" &&
    replan.reason.length > 0 &&
    typeof replan.by === "string" &&
    replan.by.length > 0
  ) {
    return { source: replan.source, reason: replan.reason, by: replan.by }
  }
  return {
    source: "replan-rule",
    reason: `Rule-based replan for ${phase.name}`,
    by: "local-planner",
  }
}

/** Combine planned authorship with the phase's tool-level execution records. */
function actionDetailForPhase(
  planned: PlannedPhaseProvenance,
  status: string,
  actions: Array<{
    tool: string
    outcome: string
    reasoning?: string
    identity?: string
    source: CheckpointProvenanceAction["source"]
    detail?: string
  }> = [],
): CheckpointActionDetail {
  return {
    reason: `${planned.reason}; phase ${status.toLowerCase()}`,
    source: planned.source,
    by: planned.by,
    provenance: {
      source: planned.source,
      reason: planned.reason,
      by: planned.by,
      actions: actions.map((action) => ({
        tool: action.tool,
        outcome: action.outcome,
        reasoning: action.reasoning,
        identity: action.identity,
        source: action.source,
        detail: action.detail,
      })),
    },
  }
}

/** Read the authoritative worker ledger without letting ledger outages fail the run. */
async function workerBudgetFor(
  bridge: BudgetStatusBridge | undefined,
  engagementId: string,
): Promise<CheckpointWorkerBudget | undefined> {
  if (!bridge || typeof bridge.budgetStatus !== "function") return undefined
  try {
    const status: WorkerBudgetStatus = await bridge.budgetStatus(engagementId)
    return {
      toolCalls: status.toolCalls,
      executedTools: [...status.executedTools],
      identities: [...status.identities],
      sessions: status.sessions,
    }
  } catch {
    return undefined
  }
}

/** Fields shared by both checkpoint writers. */
interface RunCheckpointParams {
  store: IEngagementStore
  engagement: ReturnType<IEngagementStore["getEngagement"]> & object
  plan: import("./planner/types").AssessmentPlan
  phases: PhaseRecord[]
  target: string
  roles: string[]
  findings: NormalizedFinding[]
  toolCalls: number
  startedAt: string
  completedAt?: string
  limits?: Record<string, number | string | null>
  replanUsage?: { rule: number; llm: number }
  degradationLedger: DegradationEntry[]
  actionDetails?: Record<string, CheckpointActionDetail>
}

/**
 * Persist one restart checkpoint from state already in memory. Deliberately
 * synchronous: the post-replan snapshot must be durable before the next phase
 * executes, and awaiting a worker RPC at that point would widen the crash
 * window this write exists to close. Storage failures are raised, not
 * swallowed: a run whose checkpoint could not be written must not continue as
 * if it were resumable. Test doubles without checkpoint support are skipped
 * only because the concrete store always implements it.
 */
function writeRunCheckpoint(
  params: RunCheckpointParams & { workerBudget?: CheckpointWorkerBudget },
): void {
  const store = params.store as IEngagementStore & {
    saveCheckpoint?: (checkpoint: ReturnType<typeof buildCheckpoint>) => void
  }
  if (typeof store.saveCheckpoint !== "function") return

  const proofStatus: Record<string, string> = {}
  for (const finding of params.findings) {
    proofStatus[finding.id] = finding.verificationResult?.proofStatus ?? "suspected"
  }

  const workerBudget = params.workerBudget
  const workerIdentities = (workerBudget?.identities ?? []).map((identity) => `worker:${identity}`)
  const authIdentities = [...new Set([
    ...params.roles.map((role) => `credential:${role}`),
    ...workerIdentities,
  ])].sort()

  const budgetUsage: CheckpointBudgetUsage = {
    deadlineAt: process.env.ARGUS_DEADLINE_AT,
    llmCalls: 0,
    llmFailures: 0,
    inputTokens: 0,
    outputTokens: 0,
    costUsd: 0,
    // The worker's cumulative ledger is authoritative for cost; this TS-side
    // record is an explicit unknown rather than an invented zero.
    costKnown: false,
    toolCalls: params.toolCalls,
    requestCount: 0,
  }

  store.saveCheckpoint(buildCheckpoint({
    engagement: params.engagement,
    plan: params.plan,
    phases: params.phases,
    scope: scopeEntriesFor(params.target),
    secretRefs: params.roles.map((role) => `credential:${role}`),
    authIdentities,
    limits: params.limits,
    replanUsage: params.replanUsage,
    proofStatus,
    observations: params.findings.map(
      (finding) => `${finding.tool ?? "unknown"}: ${finding.url ?? finding.title}`,
    ),
    budgetUsage,
    workerBudget,
    degradationLedger: params.degradationLedger,
    actionDetails: params.actionDetails,
    startedAt: params.startedAt,
    completedAt: params.completedAt,
  }))
}

/**
 * Persist one restart checkpoint (Stage 6.2), refreshing the worker ledger
 * snapshot first. The ledger is best-effort: it enriches reconciliation when
 * available and its absence never blocks the checkpoint. Returns the snapshot
 * it used so the caller can reuse it when no RPC is affordable.
 */
async function saveRunCheckpoint(
  params: RunCheckpointParams & { bridge?: BudgetStatusBridge },
): Promise<CheckpointWorkerBudget | undefined> {
  const engagementId = (params.engagement as { id?: unknown }).id
  const workerBudget = typeof engagementId === "string"
    ? await workerBudgetFor(params.bridge, engagementId)
    : undefined
  writeRunCheckpoint({ ...params, workerBudget })
  return workerBudget
}

export interface WorkflowRunOptions {
  target: string
  useLLM?: boolean
  workersPath?: string
  workflowsDir?: string
  /**
   * Adaptive Blitz execution. Each phase is offered to the LLM-directed phase
   * supervisor, which decides how many subagents it needs and what they
   * investigate. A phase where adaptive orchestration is unavailable runs
   * normally and is reported as degraded — never as a successful Blitz phase.
   */
  blitz?: boolean
  /**
   * Cache execution mode.
   * - "normal": read cache, write cache (default)
   * - "no_cache": skip cache reads AND writes
   * - "refresh": skip cache reads, still write results
   */
  cacheMode?: CacheMode
  /**
   * Called with status updates during assessment execution.
   * Accepts both structured ProgressEvent objects and plain strings
   * for backward compatibility.
   */
  onProgress?: (event: ProgressEvent | string) => void
  /**
   * Existing engagement ID to use instead of creating a new one.
   * The caller is responsible for creating the engagement and passing
   * the ID here. If omitted, a new engagement is created automatically.
   */
  engagementId?: string
  /**
   * Called once the engagement is resolved (created or reused) and before any
   * phase runs. Lets UI callers attach to the engagement without creating it
   * themselves — engagement creation stays here, not in the caller.
   */
  onEngagement?: (engagement: { id: string; target: string; created: boolean }) => void | Promise<void>
  /**
   * Cooperative stop: checked before each phase starts. A true result stops at
   * a phase boundary, marks remaining phases SKIPPED, and returns
   * `stopped: true` with `success: false`.
   */
  shouldStop?: () => boolean
  /**
   * Path to credentials JSON file to load for authenticated testing.
   */
  credsPath?: string
  /**
   * Feature flag overrides.
   */
  features?: Partial<Record<Feature, boolean>>
  /**
   * Enable verbose logging in the executor.
   * When true, the executor will emit additional detail about tool execution,
   * timing, and phase transitions via console.log.
   */
  verbose?: boolean
  /**
   * Verification threshold — controls which findings get browser verification.
   * Only findings with severity >= this value are verified.
   * Default: 3 (HIGH). Set to 0 to verify ALL findings, 4 for CRITICAL only,
   * or 5 to disable verification entirely.
   */
  verificationSeverityThreshold?: number
  /**
   * Custom default XSS payload to use when a finding doesn't specify one.
   * Overrides the built-in "<img src=x onerror=alert(1)>" default.
   */
  xssDefaultPayload?: string
  /**
   * What discovery (or the operator) recorded about the XSS injection point:
   * the injectable parameter, method, encoding and, for stored XSS, the separate
   * victim page. The endpoint itself comes from the finding's structured URL.
   * Without usable discovery data, XSS verification is unsupported rather than
   * pointed at a guessed page.
   */
  xssInjection?: XssDiscovery
}

export interface RecommendationIntakeResult {
  accepted: boolean
  duplicate?: boolean
  taskId?: string
  code?: string
  reason?: string
}

export interface VerifyEngagementResult {
  /** Number of findings that were verified (had a matching verifier run) */
  verified: number
  /** Number of findings where verification passed (exploit confirmed) */
  passed: number
  /** Number of findings where verification failed (exploit not confirmed) */
  failed: number
  /** Updated findings with verificationResult annotations */
  findings: NormalizedFinding[]
}

export interface WorkflowRunResult {
  engagementId: string
  findings: number
  critical: number
  high: number
  medium: number
  low: number
  info: number
  durationMs: number
  success: boolean
  /** True when a cooperative stop ended the run at a phase boundary. */
  stopped?: boolean
  /**
   * Steps the run tolerated instead of failing: phases skipped because no
   * installed tool provides their capability, and phases that failed and were
   * skipped after a retry. Empty/absent when every phase ran.
   */
  degradations?: string[]
  error?: string
  /**
   * Shared Blitz token allowance at the end of the run, and any early stop it
   * caused. Absent when the run did not use Blitz.
   */
  blitzUsage?: {
    max_total_tokens?: number
    tokens_used?: number
    remaining?: number
    uncapped?: boolean
    exhausted?: boolean
    earlyStop?: string
  }
  /** All findings with promoted confidence, for rendering summaries */
  allFindings: NormalizedFinding[]
  /**
   * Phase 0 intelligence accounting: what the run's intelligence did —
   * hypotheses received/synthesized/fired, chains fetched/applied,
   * verifications attempted/confirmed, goals created/proven. Checkpoints
   * assert on these counts; a run that reports tools but no intelligence
   * influence fails review.
   */
  intel?: {
    hypothesesReceived: number
    hypothesesSynthesized: number
    hypothesesFired: number
    chainPlansFetched: number
    chainPlansApplied: number
    verificationsAttempted: number
    verificationsConfirmed: number
    goalsCreated: number
    goalsProven: number
  }
  /** Security goals: the assessment goal plus one per verifier-proven HIGH+ finding. */
  goals?: Array<{ id: string; objective: string; state: "open" | "proven"; provenBy?: string[] }>
}

/**
 * Validate that scope is explicitly configured before an autonomous run.
 *
 * Fails hard when:
 *   - scope.mode is 'warn' or 'open' (nothing is enforced), or
 *   - scope.mode is 'allowlist' but no allowed targets are configured.
 *
 * The second case matters because the two enforcement layers disagree by
 * default: the TS validator treats an empty allowlist as "no restriction" while
 * the Python workers reject every target ("allowlist mode with no
 * allowed_targets configured"). Without this check an autonomous run would
 * start and then scan nothing.
 *
 * Pure logic so it can be unit tested without a WorkflowRunner or config file.
 *
 * @param isAutonomous - Whether ARGUS_AUTONOMOUS mode is active
 * @param scopeMode - The resolved security.scope.mode (or undefined/unset)
 * @param allowedTargets - The resolved security.scope.allowed_targets
 * @throws Error if autonomous and the scope is not explicitly configured
 */
export function validateAutonomousScopeMode(
  isAutonomous: boolean,
  scopeMode: string | undefined,
  allowedTargets?: string[],
): void {
  if (!isAutonomous) return

  // F-01: missing mode is fail-closed allowlist, not the legacy warn mode.
  const mode = scopeMode ?? "allowlist"
  if (mode === "warn" || mode === "open") {
    throw new Error(
      "[Argus] ARGUS_AUTONOMOUS=1: security.scope.mode must be explicitly set to 'allowlist' " +
      "in autonomous mode. Current mode is '" + mode + "'. " +
      "Set 'scope.mode: allowlist' and 'scope.allowed_targets' in argus.config.yaml " +
      "(or ARGUS_SCOPE_MODE=allowlist with ARGUS_ALLOWED_TARGETS=host1,host2) " +
      "to define the authorized scope, or disable autonomous mode."
    )
  }

  if (mode === "allowlist" && !(allowedTargets && allowedTargets.length > 0)) {
    throw new Error(
      "[Argus] ARGUS_AUTONOMOUS=1: scope.mode is 'allowlist' but no authorized targets are " +
      "configured, so every target would be rejected. Set 'security.scope.allowed_targets' in " +
      "argus.config.yaml or ARGUS_ALLOWED_TARGETS=host1,host2 before running autonomously."
    )
  }
}

/**
 * Format a findings summary string from raw findings.
 * Used by both TUI and CLI output.
 */
export function formatFindingsSummary(
  allFindings: WorkflowRunResult["allFindings"],
  engagementId: string,
  target: string,
): string {
  const critical = allFindings.filter((f) => f.severity >= 4)
  const high = allFindings.filter((f) => f.severity === 3)
  const medium = allFindings.filter((f) => f.severity === 2)
  const low = allFindings.filter((f) => f.severity === 1)
  const info = allFindings.filter((f) => f.severity === 0)

  const lines: string[] = [
    `**Assessment Complete: ${target}**`,
    `Engagement: \`${engagementId}\``,
    "",
    "**Summary**",
    `  Critical: ${critical.length}`,
    `  High:     ${high.length}`,
    `  Medium:   ${medium.length}`,
    `  Low:      ${low.length}`,
  ]

  if (info.length > 0) {
    lines.push(`  Info:     ${info.length}`)
  }

  // Top findings by severity
  const topFindings = [...critical, ...high, ...medium].slice(0, 5)
  if (topFindings.length > 0) {
    lines.push("", "**Top Findings**")
    for (const f of topFindings) {
      const sevLabel = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"][f.severity] ?? "UNKNOWN"
      const confLabel = ["INFO", "LOW", "MEDIUM", "HIGH", "VERIFIED", "CONFIRMED"][f.confidence] ?? "UNKNOWN"
      lines.push(`  [${sevLabel}] ${f.title} (${confLabel})`)
    }
  }

  lines.push("", `Run \`/report ${engagementId}\` for the full report.`)
  return lines.join("\n")
}

export class WorkflowRunner {
  /**
   * Bridge reference for MCP-based verification (finding_verifier tool calls).
   * Set during run() when the WorkersBridge is initialized.
   * Used by mcpVerifyFindings() to call the Python finding_verifier tool.
   */
  private executorBridge: WorkersBridge | null = null

  constructor(
    private deps?: {
      store?: IEngagementStore
      workflowRegistry?: WorkflowRegistry
      toolRegistry?: ToolRegistry
      planner?: WorkflowPlanner
      executor?: InProcessExecutor
      bridge?: WorkersBridge
      confidenceEngine?: ConfidenceEngine
      credStore?: CredentialStore
      /** Test seam: production always uses the confined managed browser. */
      openManagedBrowser?: typeof openManagedBrowser
    },
  ) {}

  /**
   * Autonomously verify HIGH/CRITICAL findings using browser-based verifiers.
   * Returns findings annotated with verificationResult for any that passed.
   */
  private async verifyFindings(
    findings: NormalizedFinding[],
    target: string,
    creds: CredentialEntry | null | undefined,
    engagementId: string,
    emit: (event: ProgressEvent | string) => void,
    options?: {
      severityThreshold?: number
      xssDefaultPayload?: string
      /** Discovered parameter/method/encoding/victim page for XSS testing. */
      xssInjection?: XssDiscovery
      /** Every supplied role, so object-access checks can use real identities. */
      credentialRoles?: Record<string, CredentialEntry>
      /** Whether `target` is the stored engagement target or a caller override. */
      targetSource?: "engagement" | "override"
    },
  ): Promise<NormalizedFinding[]> {
    const threshold = options?.severityThreshold ?? Severity.HIGH
    // If threshold is > CRITICAL (5+), disable verification entirely
    if (threshold > Severity.CRITICAL) return findings

    // Subtypes that don't require authentication can be verified without
    // credentials. The set includes:
    // - SSRF, LFI, JWT, Secrets: Never need auth (they probe the server itself)
    // - XSS: Can test unauthenticated injection points (search, contact forms,
    //   login pages, public API endpoints). Auth-only XSS endpoints are tested
    //   when credentials are available.
    // - BOLA, PrivEsc: Require credentials to compare attacker vs victim roles.
    const noAuthSubtypes = new Set([
      "xss", "xss_stored", "xss_reflected",
      "ssrf", "lfi", "path_traversal",
      "jwt", "jwt_tampering", "jwt_none_algorithm",
      "secrets", "exposed_secrets", "exposed_credentials",
    ])

    const toVerify = selectVerificationCandidates(findings, {
      threshold,
      requiresAuth: Boolean(creds),
      noAuthSubtypes,
    })
    if (toVerify.length === 0) return findings

    // Emit verification_start event for TUI display
    emit({ type: "verification_start", phaseId: "", total: toVerify.length })

    const runner = new VerificationRunner()
    const evidenceStore = this.deps?.store ?? new EngagementStore()
    const ownsEvidenceStore = !this.deps?.store
    const evidenceCollector = new EvidenceCollector(StoragePaths.evidenceDir, ConfigLoader.loadEvidenceConfig())
    if (typeof evidenceCollector.setEvidenceStore === "function") {
      evidenceCollector.setEvidenceStore(evidenceStore)
    }
    // Evidence is protected whenever its engagement database is protected.
    // Without this wiring verification artifacts for an encrypted engagement
    // were still written to disk in plaintext.
    let evidenceEng
    try {
      evidenceEng = evidenceStore.getEngagement(engagementId)
    } catch (error) {
      if (ownsEvidenceStore) (evidenceStore as EngagementStore).close?.()
      throw error
    }
    if (evidenceEng && evidenceEng.storageVersion >= 3) {
      evidenceCollector.setEncryption(engagementId)
    }
    // Verification reuses the run's authenticated browser. The engine is
    // authorized by the engagement's resolved scope and, where the platform
    // supports it, confined by the attested egress boundary; both layers get
    // the same entries. The session is stopped in the finally below on every
    // exit path (including a thrown verifier or a cancellation).
    let managed: Awaited<ReturnType<typeof openManagedBrowser>> | null = null
    try {
      managed = await (this.deps?.openManagedBrowser ?? openManagedBrowser)({
        engagementId,
        target,
        targetSource: options?.targetSource ?? "engagement",
      })
    } catch (error) {
      if (ownsEvidenceStore) (evidenceStore as EngagementStore).close?.()
      throw error
    }
    const engine = managed.engine
    const updated: NormalizedFinding[] = []
    try {
    let verifierPassed = 0
    let verifierFailed = 0
    let verifierCurrent = 0

    for (const finding of findings) {
      if (!toVerify.includes(finding)) {
        updated.push(finding)
        continue
      }

      verifierCurrent++
      let scenario
      try {
        switch (finding.subtype) {
          case "xss":
          case "xss_stored":
          case "xss_reflected": {
            // Stage 4.3: the injection point comes from what discovery found
            // (the finding's structured endpoint plus the discovered parameter,
            // method and encoding). The old `${target}/contact` guess is gone,
            // and a finding without usable discovery data is unsupported.
            const plan = xssInjectionPointForFinding(finding, target, options?.xssInjection)
            // The payload must be able to prove its own execution in the
            // victim view. Only a template with the `{{nonce}}` placeholder
            // (and the probe call) is accepted; the finding description and a
            // generic `alert(1)` fallback proved nothing about execution.
            scenario = new StoredXSSVerifier(
              engine,
              plan,
              evidenceCollector,
              engagementId,
              finding.id,
              { payloadTemplate: options?.xssDefaultPayload },
            )
            break
          }
          case "bola":
          case "idor": {
            // Stage 4.2: two real identities and a discovered resource. The
            // old code invented a "${username}_b" account with the same
            // password and guessed the path from the description; both are
            // refused by the plan rule now.
            const credentialRoles = options?.credentialRoles ?? {}
            const objectMap = loadObjectMap(engagementId)
            const mapped = objectMap ? mappedObjectForEndpoint(objectMap, finding.url ?? "") : null
            const resource = mapped
              ? resourceFromMappedObject(objectMap!, mapped, credentialRoles)
              : discoveredResourceForFinding(finding, target)
            const plan = objectAccessPlan(credentialRoles, resource)
            scenario = new BOLAVerifier(
              engine,
              target,
              plan,
              evidenceCollector,
              engagementId,
              finding.id,
            )
            break
          }
          case "privilege_escalation":
          case "privesc": {
            const endpoints = finding.description.match(/(\/[^\s,]+)/g) ?? ["/admin"]
            scenario = new PrivilegeEscalationVerifier(
              engine,
              target,
              endpoints.slice(0, 5),
              creds!,
              evidenceCollector,
              engagementId,
              finding.id,
            )
            break
          }
          case "ssrf": {
            // Extract the SSRF-prone parameter from the finding description or evidence
            const ssrfEndpoint = finding.description.match(/\/\S+/)?.[0] ?? "/"
            scenario = new SSRFVerifier(
              engine,
              target,
              ssrfEndpoint,
              evidenceCollector,
              engagementId,
              finding.id,
            )
            break
          }
          case "lfi":
          case "path_traversal": {
            // Extract the LFI-prone parameter from the finding
            const lfiParam = finding.description.match(/(?:file|page|include|path|template|load|read|document|folder|root|preview|view|dir|show|url|lang|cat)\s*[:=]\s*\S+/i)?.[0] ?? finding.description.match(/(\/[^\s,]+)/)?.[1] ?? "file"
            scenario = new LFIVerifier(
              engine,
              target,
              lfiParam.startsWith("/") ? lfiParam : `?${lfiParam}=`,
              evidenceCollector,
              engagementId,
              finding.id,
            )
            break
          }
          case "jwt":
          case "jwt_tampering":
          case "jwt_none_algorithm": {
            const protectedEndpoint = finding.description.match(/(\/[^\s,]+)/)?.[1] ?? "/admin"
            // Try to extract an original JWT from finding evidence
            const jwtMatch = finding.description.match(/eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/)
            scenario = new JWTVerifier(
              engine,
              target,
              protectedEndpoint,
              jwtMatch?.[0],
              evidenceCollector,
              engagementId,
              finding.id,
            )
            break
          }
          case "secrets":
          case "exposed_secrets":
          case "exposed_credentials": {
            const scanEndpoint = finding.description.match(/(\/[^\s,]+)/)?.[1] ?? "/"
            scenario = new SecretsExposureVerifier(
              engine,
              target,
              scanEndpoint,
              evidenceCollector,
              engagementId,
              finding.id,
            )
            break
          }
          default:
            updated.push(finding)
            continue
        }

        // Emit verification_progress event for TUI display
        emit({
          type: "verification_progress",
          phaseId: "",
          current: verifierCurrent,
          total: toVerify.length,
          findingTitle: finding.title,
          findingSubtype: finding.subtype,
        })
        const result = await runner.run(scenario)
        const contract = verificationContractFor(finding.subtype, "typescript")
        // W1.3: the browser proof is contract-shaped and submitted to the
        // Python verification ledger. Only a persisted row may back a
        // reproduced/verified claim.
        const proof = browserProofFrom({
          engagementId,
          findingId: finding.id,
          findingType: finding.subtype,
          target: finding.url ?? target,
          verifier: scenario.name,
          result,
          contract,
        })
        const persistence = await this.persistBrowserProof(proof, emit)
        // One conversion from verifier result to stored claim: status, controls
        // and (when a step threw) the verifier's error detail.
        let verificationResult: VerificationResult = verificationResultFrom({
          verifier: scenario.name,
          result,
          // P6: the stored claim names the versioned contract that ran, so a
          // later reader can audit what the verifier actually proved.
          contract,
        })

        if (verificationResult.proofStatus === ProofStatus.REPRODUCED) {
          if (persistence.persisted && persistence.verificationResultId) {
            verificationResult = {
              ...verificationResult,
              verificationResultId: persistence.verificationResultId,
            }
          } else {
            // A proof the authoritative ledger refused is not a verification:
            // keep the claim below VERIFIED and preserve the persistence error.
            verificationResult = {
              ...verificationResult,
              passed: false,
              proofStatus: ProofStatus.INCONCLUSIVE,
              summary: `${verificationResult.summary} — not persisted to the Python verification ledger: ${persistence.error}`,
              error: {
                step: "collectEvidence",
                name: "VerificationPersistenceError",
                message: persistence.error,
              },
            }
          }
        } else if (persistence.persisted && persistence.verificationResultId) {
          verificationResult = {
            ...verificationResult,
            verificationResultId: persistence.verificationResultId,
          }
        }

        if (verificationResult.passed) {
          verifierPassed++
        } else {
          verifierFailed++
        }

        // Store verification evidence on the finding so the confidence engine's
        // HIGH→VERIFIED rule can use it. Without this, even passed verification
        // doesn't cascade beyond HIGH confidence.
        const rawVerificationEvidence = Array.isArray(result.evidence)
          ? result.evidence
          : []
        const verificationEvidence: EvidencePackage[] = rawVerificationEvidence
          .filter((e): e is EvidencePackage =>
            !!e && typeof e === "object" && (e as EvidencePackage).packageId !== undefined,
          )

        updated.push({
          ...finding,
          verificationResult,
          evidence: verificationEvidence.length > 0
            ? verificationEvidence
            : finding.evidence,  // Keep original evidence if verifier returned none
        })
        emit(`✓ Verification ${verificationResult.passed ? "passed" : "failed"} for ${finding.title}`)
      } catch (error) {
        verifierFailed++
        if (error instanceof XssProbeError || error instanceof XssPlanError) {
          // Stage 4.3: a payload that cannot prove execution (or a context that
          // cannot observe it) is unsupported, never a silent "not vulnerable".
          const failure: VerifierResult = {
            passed: false,
            proofStatus: ProofStatus.UNSUPPORTED,
            confidence: Confidence.INFORMATIONAL,
            confidenceScore: 0,
            evidence: [],
            summary: `XSS verification unsupported: ${error.message}`,
            controls: [],
            identity: [],
            error: { step: "setup", name: error.name, message: error.message },
          }
          const contract = verificationContractFor(finding.subtype, "typescript")
          const proof = browserProofFrom({
            engagementId,
            findingId: finding.id,
            findingType: finding.subtype,
            target: finding.url ?? target,
            verifier: "xss",
            result: failure,
            contract,
          })
          const persistence = await this.persistBrowserProof(proof, emit)
          const verificationResult = verificationResultFrom({
            verifier: "xss",
            result: failure,
            contract,
          })
          updated.push({
            ...finding,
            verificationResult: persistence.persisted && persistence.verificationResultId
              ? { ...verificationResult, verificationResultId: persistence.verificationResultId }
              : verificationResult,
          })
          emit(`⚠ XSS verification unsupported for ${finding.title}: ${error.message}`)
          continue
        }
        if (error instanceof ObjectAccessPlanError) {
          // The check could not be set up honestly (no second identity or no
          // discovered resource). Record it as unsupported, never as observed.
          const detail = error as ObjectAccessPlanError
          const failure: VerifierResult = {
            passed: false,
            proofStatus: ProofStatus.UNSUPPORTED,
            confidence: Confidence.INFORMATIONAL,
            confidenceScore: 0,
            evidence: [],
            summary: `Object-access verification unsupported: ${detail.message}`,
            controls: [],
            identity: [],
            error: { step: "setup", name: detail.name, message: detail.message },
          }
          const contract = verificationContractFor(finding.subtype, "typescript")
          const proof = browserProofFrom({
            engagementId,
            findingId: finding.id,
            findingType: finding.subtype,
            target: finding.url ?? target,
            verifier: "bola",
            result: failure,
            contract,
          })
          const persistence = await this.persistBrowserProof(proof, emit)
          const verificationResult = verificationResultFrom({
            verifier: "bola",
            result: failure,
            contract,
          })
          updated.push({
            ...finding,
            verificationResult: persistence.persisted && persistence.verificationResultId
              ? { ...verificationResult, verificationResultId: persistence.verificationResultId }
              : verificationResult,
          })
          emit(`⚠ Object-access verification unsupported for ${finding.title}: ${detail.message}`)
          continue
        }
        updated.push(finding)
        emit(`⚠ Verification error for ${finding.title}: ${(error as Error).message}`)
      }
    }

    // Emit verification_complete event for TUI display
    emit({
      type: "verification_complete",
      phaseId: "",
      passed: verifierPassed,
      failed: verifierFailed,
      total: toVerify.length,
    })

      try {
        await engine.close()
      } catch (closeErr) {
        // Blocker 21: Log engine close failures so they're observable
        console.warn(`[workflow-runner] Engine close error: ${(closeErr as Error).message}`)
      }

      return updated
    } finally {
      try {
        if (managed) await managed.stop()
      } finally {
        if (ownsEvidenceStore) (evidenceStore as EngagementStore).close?.()
      }
    }
  }

  /**
   * Write one contract-shaped browser proof to the authoritative Python ledger.
   * A browser result is only a verified claim when the Python store returned
   * a row id for it.
   */
  private async persistBrowserProof(
    proof: BrowserProof,
    emit: (event: ProgressEvent | string) => void,
  ): Promise<{ persisted: boolean; verificationResultId?: string; error: string }> {
    const bridge = (this.executorBridge ?? this.deps?.bridge) as
      | (WorkersBridge & {
          recordVerification?: (proof: BrowserProof) => Promise<{
            persisted?: boolean
            verification_result_id?: string
            error?: string
          }>
        })
      | undefined
    if (!bridge || typeof bridge.recordVerification !== "function") {
      const error =
        "MCP bridge unavailable; the browser proof cannot be written to the Python verification ledger"
      emit(`⚠ Browser proof not persisted for ${proof.findingId}: ${error}`)
      return { persisted: false, error }
    }
    try {
      const result = await bridge.recordVerification(proof)
      const resultId =
        typeof result?.verification_result_id === "string"
          ? result.verification_result_id.trim()
          : ""
      if (result?.persisted === true && resultId) {
        return { persisted: true, verificationResultId: resultId, error: "" }
      }
      const error =
        typeof result?.error === "string" && result.error.trim()
          ? result.error.trim()
          : "Python verification ledger refused the browser proof"
      emit(`⚠ Browser proof not persisted for ${proof.findingId}: ${error}`)
      return { persisted: false, error }
    } catch (err) {
      const error = `browser proof submission failed: ${(err as Error).message}`
      emit(`⚠ ${error}`)
      return { persisted: false, error }
    }
  }

  /**
   * Verify findings for an existing engagement — public entry point for
   * WebSocket/SSE event-driven verification (Gap 1.1 end-to-end).
   *
   * When the Python orchestrator's run_scan() completes, it emits a
   * VERIFICATION_RECOMMENDED event via the WebSocket. This method can be
   * called by any event handler that receives that event, providing an
   * integration point for the TUI, CLI, or API.
   *
   * Steps:
   * 1. Loads all findings from the engagement store
   * 2. Filters for findings that need browser verification (severity >= threshold)
   * 3. Runs browser-based verifiers (BOLA, XSS, PrivEsc, SSRF, LFI, JWT, Secrets)
   * 4. Annotates findings with verification results
   * 5. Saves updated findings back to the store
   *
   * @param engagementId - The engagement to verify findings for.
   * @param options - Optional overrides (severity threshold, creds, etc.)
   * @returns Number of findings verified, and how many passed.
   */
  async verifyEngagement(
    engagementId: string,
    options?: {
      targetUrl?: string
      credsPath?: string
      severityThreshold?: number
      onProgress?: (event: ProgressEvent | string) => void
    },
  ): Promise<VerifyEngagementResult> {
    const emit = (event: ProgressEvent | string) => {
      options?.onProgress?.(event)
      if (typeof event !== "string") handleProgressEvent(event, engagementId)
    }

    const store = this.deps?.store ?? new EngagementStore()
    const engagement = store.getEngagement(engagementId)
    if (!engagement) {
      emit(`Engagement not found: ${engagementId}`)
      return { verified: 0, passed: 0, failed: 0, findings: [] }
    }

    const targetUrl = options?.targetUrl ?? engagement.target ?? ""
    if (!targetUrl) {
      emit(`No target URL for engagement ${engagementId}`)
      return { verified: 0, passed: 0, failed: 0, findings: [] }
    }

    emit(`⠋ Loading findings for engagement ${engagementId}...`)
    const allFindings = store.getFindings(engagementId) as NormalizedFinding[]
    if (!allFindings || allFindings.length === 0) {
      emit(`No findings to verify for engagement ${engagementId}`)
      return { verified: 0, passed: 0, failed: 0, findings: [] }
    }

    emit({ type: "verification_start", phaseId: "", total: allFindings.length })
    emit(`✓ Loaded ${allFindings.length} findings — running browser verification...`)

    // Load credentials
    const credStore = this.deps?.credStore ?? new CredentialStore()
    const creds = options?.credsPath ? credStore.load(options.credsPath) : credStore.load()
    const defaultCreds = credStore.getDefaultCredentials()
    const credentialRoles = credStore.getAllCredentials()
    credStore.clear()

    // Run verification using the existing verifyFindings logic
    const verifiedFindings = await this.verifyFindings(
      allFindings,
      targetUrl,
      defaultCreds,
      engagementId,
      emit,
                  {
              severityThreshold: options?.severityThreshold,
              credentialRoles,
              targetSource: options?.targetUrl ? "override" : "engagement",
              xssInjection: (options as { xssInjection?: XssDiscovery } | undefined)?.xssInjection,
            },
    )

    // Confidence promotion cascade: full while-loop through all tiers.
    // Each promote() call advances at most one tier, so the while loop
    // is required to reach CONFIRMED from any starting confidence. The engine
    // — not a bare `passed` flag — decides where it stops: metadata ends at
    // HIGH and only a reproduced verification with real proof may confirm, so
    // repeating promote() cannot override a failed check (Stage 4.1).
    const confidenceEngine = this.deps?.confidenceEngine ?? new ConfidenceEngine()
    for (const finding of verifiedFindings) {
      let promoted = confidenceEngine.promote(finding)
      while (promoted !== finding.confidence) {
        finding.confidence = promoted
        promoted = confidenceEngine.promote(finding)
      }
    }

    // Save updated findings back to the store with verification results
    const verifiedCount = verifiedFindings.filter((f) => f.verificationResult).length
    const passedCount = verifiedFindings.filter((f) => f.verificationResult?.passed).length
    const failedCount = verifiedFindings.filter((f) => f.verificationResult && !f.verificationResult.passed).length

    store.saveFindings(engagementId, verifiedFindings)

    emit({
      type: "verification_complete",
      phaseId: "",
      passed: passedCount,
      failed: failedCount,
      total: verifiedCount,
    })
    emit(`✓ Verification complete: ${passedCount} passed, ${failedCount} failed (${verifiedCount} total verified)`)

    return { verified: verifiedCount, passed: passedCount, failed: failedCount, findings: verifiedFindings }
  }

  /**
   * Run MCP-based verification for HIGH+ findings using the Python
   * finding_verifier tool (HTTP-based: SQLi, XSS, Open Redirect).
   *
   * This is a supplement to browser-based verification. It sends lightweight
   * HTTP probes to confirm findings like SQLi payload reflection, XSS payload
   * reflection, and open redirect chains.
   *
   * Findings that have already passed browser verification are skipped since
   * they already have higher-confidence verification results.
   */
  private async mcpVerifyFindings(
    findings: NormalizedFinding[],
    target: string,
    engagementId: string,
    emit: (event: ProgressEvent | string) => void,
  ): Promise<NormalizedFinding[]> {
    // Finding types that the Python finding_verifier can verify via HTTP
    const mcpVerifiableTypes = new Set([
      "sqli", "sql-injection", "sql_injection",
      "xss", "cross-site-scripting",
      "open-redirect", "open_redirect",
    ])

    const toVerify = selectVerificationCandidates(findings, {
      threshold: 3,  // HIGH+
      subtypes: mcpVerifiableTypes,
    })

    if (toVerify.length === 0) return findings

    // Get the bridge from the executor (set during run())
    // We access it via the deps pattern — bridge is created in run()
    // and available through the executor's bridge reference.
    // For standalone use, we check this.deps?.bridge first.
    // MCP call is best-effort — failures don't block the assessment.
    const finderResult = { verifiedCount: 0 }

    // Emit MCP verification start event
    emit({
      type: "verification_start",
      phaseId: "mcp",
      total: toVerify.length,
    })

    await Promise.all(
      toVerify.map(async (finding, idx) => {
        try {
          // Emit MCP verification progress
          emit({
            type: "verification_progress",
            phaseId: "mcp",
            current: idx + 1,
            total: toVerify.length,
            findingTitle: finding.title,
            findingSubtype: finding.subtype,
          })
          emit(`⠋ MCP-verifying ${finding.subtype} finding: ${finding.title}`)

          const endpoint = finding.url ?? finding.description?.match(/(https?:\/\/[^\s]+)/)?.[1] ?? target
          const payload = finding.description?.includes("<script>")
            ? finding.description
            : Array.isArray(finding.evidence)
              ? finding.evidence[0]?.artifacts?.[0]?.path ?? ""
              : ""

          // The bridge must be available — if not, skip MCP verification.
          let result: ToolResult | null = null
          try {
            // Use the properly-typed private field set during run().
            // If it's null, the bridge was never assigned (run() failed early
            // or mcpVerifyFindings was called outside the run() context).
            if (!this.executorBridge) {
              emit("⚠ MCP verification skipped: bridge not available (run() may not have completed setup)")
            } else if (this.executorBridge.callTool) {
              result = await this.executorBridge.callTool(
                "finding_verifier",
                {
                  target,
                  finding_type: finding.subtype,
                  payload,
                  endpoint,
                  engagement_id: engagementId,
                  finding_id: finding.id,
                },
                60000,  // 60s timeout
                undefined,
                engagementId,
              )
            }
          } catch (bridgeErr) {
            console.warn(`[MCP] verification bridge call failed for ${finding.id}: ${(bridgeErr as Error).message}`)
            emit(`⚠ MCP bridge call failed for ${finding.subtype} finding: ${(bridgeErr as Error).message}`)
          }

          // F-10: read the typed verification contract. Legacy/mocked results
          // and text-only JSON are parsed strictly; malformed output is never
          // treated as a genuine negative result.
          let verification: ContractVerificationResult | undefined = result?.verification
          if (result && !verification) {
            const fallback =
              result.structured && result.structured.length > 0
                ? result.structured[0]
                : result.data
            verification = parseVerificationResult(fallback, {
              findingId: finding.id,
              engagementId,
            })
          }
          if (verification?.state === "malformed") {
            console.warn(
              `[MCP] malformed verification result for ${finding.id} (${finding.subtype}) in engagement ${engagementId}: ${verification.reason}`,
            )
            emit(
              `⚠ MCP verification output was malformed for ${finding.title}: ${verification.reason}`,
            )
            return
          }

          if (
            result?.success &&
            verification &&
            isAuthoritativeVerification(verification, {
              findingId: finding.id,
              engagementId,
            })
          ) {
            finderResult.verifiedCount++
            finding.verificationResult = {
              passed: true,
              // An HTTP probe is reachability, not exploit proof: the finding is
              // suspected, and the later stages must not promote it further on
              // the strength of this answer alone.
              proofStatus: ProofStatus.SUSPECTED,
              confidence: 0.8,  // MCP HTTP verification — reasonable confidence
              summary: `MCP verified: ${verification.reason || "HTTP probe confirmed"}`,
              verifier: verification.verifier || "finding_verifier",
              verifiedAt: new Date().toISOString(),
              controls: [],
            }
            emit(`✓ MCP verification passed for ${finding.title}`)
          } else if (result) {
            const stateLabel = verification?.state ?? "unknown"
            const reason = verification?.reason || verification?.error || result.error || "no reason"
            emit(`⚠ MCP verification did not confirm for ${finding.title} (${stateLabel}): ${reason}`)
          }
        } catch (verificationErr) {
          // Best-effort: a single finding's verification failure must not abort
          // the run, but it must be observable.
          console.warn(
            `[MCP] verification failed for ${finding.id}: ${(verificationErr as Error).message}`,
          )
          emit(`⚠ MCP verification failed for ${finding.title}: ${(verificationErr as Error).message}`)
        }
      }),
    )

    // Emit MCP verification complete event
    emit({
      type: "verification_complete",
      phaseId: "mcp",
      passed: finderResult.verifiedCount,
      failed: toVerify.length - finderResult.verifiedCount,
      total: toVerify.length,
    })

    if (finderResult.verifiedCount > 0) {
      emit(`✓ MCP verification: ${finderResult.verifiedCount} finding(s) confirmed`)
    }

    return findings
  }

  /**
   * Subscribe to VERIFICATION_RECOMMENDED events and automatically dispatch
   * browser verification when they arrive. This completes the Gap 1.1
   * end-to-end: the Python orchestrator emits events via run_verification(),
   * and this listener picks them up without manual intervention.
   *
   * The listener accepts a callback-based event source (e.g., from the TUI's
   * SSE stream, WebSocket handler, or MCP bridge). When a matching event
   * arrives, it calls verifyEngagement() to run browser verifiers.
   *
   * Usage with an SSE/WebSocket event source:
   * ```typescript
   * const runner = new WorkflowRunner()
   * const unsub = runner.subscribeToVerificationEvents({
   *   onEvent: (handler) => {
   *     // Wire to your event transport:
   *     // sseClient.on("message", handler)
   *     // websocket.on("message", handler)
   *     return () => { }  // cleanup function
   *   },
   * })
   * ```
   *
   * Note: The handler receives the **parsed event object**, not a message
   * wrapper. If your transport delivers wrapped events (e.g., MessageEvent
   * with a .data property), extract the inner payload before passing it
   * to the handler.
   *
   * @param source - Event source with an onEvent callback and optional targetUrl
   * @returns An unsubscribe function to stop listening
   */
  subscribeToVerificationEvents(source: {
    /**
     * Called to register the event handler. Receives a function that should
     * be called for every incoming event. Returns a cleanup function that
     * will be called to unsubscribe.
     */
    onEvent: (handler: (event: unknown) => void) => (() => void) | undefined
    /** Optional target URL override for verification */
    targetUrl?: string
    /** Optional severity threshold (default: Severity.HIGH = 3) */
    severityThreshold?: number
    /** Optional progress callback for status updates */
    onProgress?: (event: ProgressEvent | string) => void
  }): () => void {
    const pendingVerifications = new Set<string>()

    // Subscribe to events — handle both sync and async subscription APIs
    let cleanup: (() => void) | undefined
    try {
      cleanup = source.onEvent(async (rawEvent: unknown) => {
        try {
          const event = rawEvent as Record<string, unknown>

          // Check if this is a VERIFICATION_RECOMMENDED event from the Python orchestrator
          // The event can arrive in multiple formats depending on the transport:
          // 1. scanner_activity with tool_name="verification_runner" and activity="Browser verification recommended"
          // 2. A structured event with type/stype matching verification patterns
          const isVerificationEvent =
            // Format 1: scanner_activity from WebSocketEventPublisher
            (event.tool_name === "verification_runner" &&
              typeof event.activity === "string" &&
              event.activity.toLowerCase().includes("verification")) ||
            // Format 2: Direct event type match
            (typeof event.type === "string" &&
              (event.type.toUpperCase() === "VERIFICATION_RECOMMENDED" ||
                event.type === "scanner_activity")) ||
            // Format 3: Details field with finding_ids
            (typeof event.details === "string" &&
              event.details.includes("finding_ids"))

          if (!isVerificationEvent) return

          // Extract engagement ID from the event
          let eventEngagementId: string | undefined =
            (event.engagement_id as string) ??
            (event.engagementId as string)

          if (!eventEngagementId) {
            // Try to extract from details JSON
            if (typeof event.details === "string") {
              try {
                const details = JSON.parse(event.details)
                eventEngagementId = details.engagement_id as string
              } catch {
                // Ignore parse failures
              }
            }
          }

          if (!eventEngagementId) return

          // Deduplicate: don't verify the same engagement concurrently
          if (pendingVerifications.has(eventEngagementId)) return
          pendingVerifications.add(eventEngagementId)

          try {
            const result = await this.verifyEngagement(eventEngagementId, {
              targetUrl: source.targetUrl,
              severityThreshold: source.severityThreshold,
              onProgress: source.onProgress,
            })

            if (result.verified > 0) {
              source.onProgress?.(`✓ Auto-verification complete for ${eventEngagementId}: ${result.passed} passed, ${result.failed} failed`)
            }
          } finally {
            pendingVerifications.delete(eventEngagementId)
          }
        } catch {
          // Event processing is best-effort — don't crash on malformed events
        }
      })
    } catch {
      // Subscription setup failed — cleanup is undefined
    }

    return () => { cleanup?.() }
  }

  /**
   * Run an assessment workflow against a target.
   * Creates an engagement, plans phases, executes them, and returns results.
   * Calls onProgress() with status updates for live TUI feedback.
   */
  /**
   * Accept a structured recommendation from an intelligence component or an
   * operator and turn an accepted one into a persisted, schedulable task.
   *
   * A recommendation is validated for engagement identity, source, scope,
   * shape and duplication. It never executes anything: the task it creates is
   * PENDING and reaches execution only through the normal scheduler, policy,
   * approval and executor boundaries.
   */
  async submitRecommendation(
    engagementId: string,
    recommendation: TaskRecommendation,
  ): Promise<RecommendationIntakeResult> {
    const store = this.deps?.store ?? new EngagementStore()
    const engagement = store.getEngagement(engagementId)
    if (!engagement) {
      return { accepted: false, code: "engagement_not_found", reason: `Engagement ${engagementId} not found` }
    }
    if (isTerminalEngagementStatus(engagement.status)) {
      return {
        accepted: false,
        code: "terminal_engagement",
        reason: `Engagement ${engagementId} is ${engagement.status}; it cannot accept new work`,
      }
    }
    const taskStore = asTaskStore(store)
    if (!taskStore) {
      return {
        accepted: false,
        code: "store_unsupported",
        reason: "This engagement store does not support persisted tasks",
      }
    }
    const existingTasks = taskStore.listTasks(engagementId)
    const result = validateRecommendation(
      // A payload that names another engagement stays a mismatch and is
      // rejected; only an omitted engagementId is filled from the call site.
      { ...recommendation, engagementId: recommendation?.engagementId ?? engagementId },
      {
        engagementId,
        engagementTarget: engagement.target,
        existingTasks,
        validator: getTargetValidator(),
      },
    )
    if (!result.ok) {
      try {
        store.appendAuditLog(
          engagementId,
          "RECOMMENDATION_REJECTED",
          `${result.code}: ${result.reason}`,
          { source: String(recommendation?.source ?? "unknown") },
        )
      } catch { /* audit is best-effort */ }
      return { accepted: false, code: result.code, reason: result.reason }
    }
    if (result.duplicate) {
      try {
        store.appendAuditLog(
          engagementId,
          "RECOMMENDATION_DUPLICATE",
          `Duplicate recommendation matches task ${result.task.taskId}`,
          { taskId: result.task.taskId, source: result.task.source },
        )
      } catch { /* audit is best-effort */ }
      return {
        accepted: true,
        duplicate: true,
        taskId: result.task.taskId,
        reason: result.reason,
      }
    }
    try {
      taskStore.saveTask(result.task)
    } catch (error) {
      return {
        accepted: false,
        code: "persistence_failure",
        reason: (error as Error).message,
      }
    }
    return { accepted: true, duplicate: false, taskId: result.task.taskId }
  }

  async run(options: WorkflowRunOptions): Promise<WorkflowRunResult> {
    const startTime = Date.now()
    const target = options.target
    const userEmit = options.onProgress
    const emit = (event: ProgressEvent | string) => {
      userEmit?.(event)
      if (typeof event !== "string") handleProgressEvent(event, engagementId)
    }

    // ── Target scope validation (hard guardrail) ──
    const validator = getTargetValidator()
    const validationResult = await validator.validateTarget(target)
    if (!validationResult.valid) {
      throw new Error(validationResult.message)
    }
    if (!validationResult.dnsReachable) {
      emit(`⚠ Target DNS resolution failed for ${target} — target may be unreachable`)
    }
    emit(`✓ Target validated: ${target}`)

    // ── Target confirmation (soft guardrail, Task 4.1) ──
    // When security.scope.require_confirmation is true and the target is not
    // in the allowed list, prompt the user for confirmation before proceeding.
    // Respects ARGUS_AUTO_APPROVE=1 (auto-approves). Non-TTY auto-approves.
    if (validator.requiresConfirmation(target)) {
      if (process.env.ARGUS_AUTO_APPROVE === "1") {
        emit(`✓ Target confirmation auto-approved (ARGUS_AUTO_APPROVE=1)`)
      } else if (!process.stdout.isTTY || process.env.ARGUS_MODE === "1") {
        // The TUI owns stdin as well as the screen, so a raw prompt here would
        // never see a keystroke and would abort the run after 30s.
        emit(`✓ Target auto-confirmed (${process.env.ARGUS_MODE === "1" ? "TUI" : "non-TTY"})`)
      } else {
        process.stderr.write(`\n⚠  Target Confirmation Required\n`)
        process.stderr.write(`   Target: ${target}\n`)
        process.stderr.write(`   This target is not in the allowed targets list.\n`)
        process.stderr.write(`   Proceed? [y/N] `)

        const confirmed = await new Promise<boolean>((resolve) => {
          const stdin = process.stdin
          stdin.resume()
          const done = (result: boolean) => {
            stdin.pause()
            stdin.removeAllListeners("data")
            clearTimeout(timer)
            resolve(result)
          }
          stdin.once("data", (data: Buffer) => {
            const input = data.toString().trim().toLowerCase()
            process.stderr.write("\n")
            done(input === "y" || input === "yes")
          })
          const timer = setTimeout(() => {
            process.stderr.write("\n   Confirmation timed out.\n\n")
            done(false)
          }, 30000)
        })

        if (!confirmed) {
          throw new Error(`Target "${target}" not confirmed by user.`)
        }
        emit(`✓ Target confirmed by user`)
      }
    }

    // Paths resolved from the central project-root helper (shared/path.ts)
    const workersPath = options.workersPath ?? MCP_WORKER_PATH
    const workflowsDir = options.workflowsDir ?? resolve(PROJECT_ROOT, "Argus-Tui/packages/opencode/src/argus/workflows")
    const toolsPath = join(workflowsDir, "tool-definitions.yaml")

    // ── 0. Sweep plaintext scratch files from any previous session ──
    // `EncryptedDbHandle` writes the decrypted engagement database next to the
    // encrypted one while a session is open, and only a clean `close()` removes
    // it. Every crash or SIGKILL therefore left a plaintext copy of an
    // engagement database on disk permanently (950+ had accumulated here). The
    // encrypted `.db` is not touched.
    try {
      const { sweepEngagementsDir } = await import("./storage/encrypted-db")
      const { StoragePaths } = await import("./storage/paths")
      // Startup runs before any session for this process; every scratch copy
      // left here belongs to a terminated process and must not persist.
      const swept = sweepEngagementsDir(StoragePaths.engagementsDir, 0)
      if (swept.length > 0) {
        emit(`✓ Removed ${swept.length} leftover plaintext engagement file(s) from previous sessions`)
      }
    } catch (sweepErr) {
      emit(`⚠ Plaintext scratch sweep skipped: ${(sweepErr as Error).message}`)
    }

    // ── 1. Create or use existing engagement ──
    const store = this.deps?.store ?? new EngagementStore()
    // Register exit handler for clean SQLite shutdown (blocker 41)
    store.registerExitHandler()
    let engagementId = options.engagementId
    if (engagementId) {
      // Verify the engagement exists
      const existing = store.getEngagement(engagementId)
      if (!existing) {
        throw new Error(`Engagement ${engagementId} not found in store`)
      }
      store.updateStatus(engagementId, "RUNNING")
      await options.onEngagement?.({ id: engagementId, target, created: false })
      emit(`✓ Using existing engagement: \`${engagementId}\``)
    } else {
      const engagement = store.createEngagement(target, "assessment")
      engagementId = engagement.id
      store.updateStatus(engagementId, "RUNNING")
      await options.onEngagement?.({ id: engagementId, target, created: true })
      emit(`✓ Engagement created: \`${engagementId}\``)
    }

    // Stage 6.2: explicit UTC timestamp for the run, persisted in every
    // checkpoint. Missing progress is never inferred from this timestamp.
    const runStartedAt = new Date().toISOString()

    // ── 2. Load credentials, feature flags & replan config ──
    // One resolution for the whole runtime: user → project → env, with this
    // run's CLI overrides applied last. Building a fresh FeatureFlags here and
    // loading only the project file ignored user config and let project/env
    // values overwrite CLI flags.
    const featureFlags = resolveFeatureFlags({ cli: options.features })
    let configMaxReplans: number | undefined
    let configLlmMaxReplans: number | undefined
    const isAutonomous = isAutonomousMode()
    try {
      const { readFileSync } = await import("fs")
      const { parse: YAML } = await import("yaml")
      const configPath = join(process.cwd(), "argus.config.yaml")
      const raw = readFileSync(configPath, "utf-8")
      const parsed = YAML(raw) as {
        replan?: { max_cycles?: number; llm_max_cycles?: number }
      } | undefined
      configMaxReplans = parsed?.replan?.max_cycles
      configLlmMaxReplans = parsed?.replan?.llm_max_cycles
    } catch (configErr) {
      if (isAutonomous) {
        // Refused before it starts — do not leave the engagement reading RUNNING.
        store.updateStatus(engagementId, "FAILED")
        throw new Error(
          "[Argus] ARGUS_AUTONOMOUS=1: config file 'argus.config.yaml' is missing or malformed. " +
          "A valid config file is required in autonomous mode. Fix the file or disable autonomous mode."
        )
      }
      // Blocker 21: Log the actual error so silent config fallback is observable
      console.warn("Config file missing or invalid, using defaults:", (configErr as Error).message)
      /* config file missing or invalid — use defaults */
    }

    // The limits that actually bound this run, resolved once. Persisting the
    // numbers (not the config-or-null) is what stops a restart from re-reading
    // a different environment and granting an allowance this run never had.
    const envLimit = (name: string): number | undefined => {
      const raw = process.env[name]
      if (raw === undefined || raw === "") return undefined
      const parsed = Number(raw)
      return Number.isFinite(parsed) && parsed >= 0 ? parsed : undefined
    }
    const effectiveMaxReplans = configMaxReplans ?? envLimit("ARGUS_MAX_REPLANS") ?? MAX_REPLANS
    const effectiveLlmMaxReplans = configLlmMaxReplans ?? envLimit("ARGUS_LLM_MAX_REPLANS") ?? LLM_MAX_REPLANS
    const runLimits = {
      maxReplans: effectiveMaxReplans,
      llmMaxReplans: effectiveLlmMaxReplans,
      deadlineAt: process.env.ARGUS_DEADLINE_AT ?? null,
    }
    // Last worker-ledger snapshot written to a checkpoint. The post-replan
    // checkpoint reuses it instead of issuing an RPC, so a slow or dead worker
    // cannot delay the durable record of work that was already decided.
    let lastWorkerBudget: CheckpointWorkerBudget | undefined

    // Autonomous mode requires scope to be explicitly configured so out-of-scope
    // targets are rejected instead of warned (blocker 36 fix). This runs OUTSIDE
    // the try above — otherwise its own error is swallowed and re-reported as a
    // "config file missing or malformed" failure.
    //
    // Resolved through the validator so ARGUS_SCOPE_MODE / ARGUS_ALLOWED_TARGETS
    // overrides are honoured — the same values the enforcer uses.
    if (isAutonomous) {
      try {
        const resolvedScope = getTargetValidator().load().scope
        validateAutonomousScopeMode(isAutonomous, resolvedScope?.mode, resolvedScope?.allowed_targets)
      } catch (scopeErr) {
        // Same reason as above: a refused run never started, so it must not
        // linger as RUNNING in `argus engagements`.
        store.updateStatus(engagementId, "FAILED")
        throw scopeErr
      }
    }

    const credStore = this.deps?.credStore ?? new CredentialStore()
    const creds = options.credsPath ? credStore.load(options.credsPath) : credStore.load()
    let defaultCreds = credStore.getDefaultCredentials()
    let configuredRoles = credStore.getAllCredentials()
    // A target with no usable credentials still has an authenticated surface.
    // If it offers self-registration, provision attacker/victim accounts
    // in-memory (never overwriting the operator's stored credentials file) so
    // BOLA/BOPLA/card/bill/merchant checks run authenticated. Set
    // ARGUS_AUTO_PROVISION_CREDENTIALS=0 to opt out.
    if (process.env.ARGUS_AUTO_PROVISION_CREDENTIALS !== "0") {
      let needsProvision = !defaultCreds || credStore.listRoles().length < 2
      if (!needsProvision && defaultCreds) {
        const { credentialsAuthenticate } = await import("./engagement/auto-credentials")
        needsProvision = !(await credentialsAuthenticate(target, defaultCreds))
      }
      if (needsProvision) {
        const { autoProvisionCredentials } = await import("./engagement/auto-credentials")
        const provisioned = await autoProvisionCredentials(target)
        if (provisioned) {
          credStore.setData(provisioned)
          defaultCreds = credStore.getDefaultCredentials()
          configuredRoles = credStore.getAllCredentials()
          store.appendAuditLog(
            engagementId,
            "CREDENTIALS_PROVISIONED",
            `Auto-provisioned test accounts for roles: ${credStore.listRoles().join(", ")}`,
          )
          emit(`✓ Auto-provisioned ${credStore.listRoles().length} test account(s) for authenticated checks`)
        }
      }
    }
    if (defaultCreds) {
      store.appendAuditLog(engagementId, "CREDS_LOADED", `Loaded credentials for roles: ${credStore.listRoles().join(", ")}`)
    }

    // ── 3. Load registries ──
    const workflowRegistry = this.deps?.workflowRegistry ?? new WorkflowRegistry(workflowsDir)
    workflowRegistry.loadAll()
    const toolRegistry = this.deps?.toolRegistry ?? new ToolRegistry()
    toolRegistry.load(toolsPath)

    // ── 4. Plan ──
    // A silent death here used to leave a cold log and a bare RUNNING row: the
    // LLM planning call can take ~15 min on CPU with zero output, so an
    // external kill in that window was indistinguishable from a hang. The
    // heartbeat below proves liveness; the audit lines prove position.
    const heartbeat = (step: string) => {
      const at = new Date().toISOString()
      emit(`⠋ Planning assessment... (${step}, ${at})`)
      try {
        store.appendAuditLog(engagementId, "PLANNING_HEARTBEAT", `${step} at ${at}`)
      } catch { /* audit is best-effort; the stderr line is the record */ }
    }
    heartbeat("registries loaded")
    const planner = this.deps?.planner ?? new WorkflowPlanner(workflowRegistry, toolRegistry)
    // Determine whether to use LLM: explicit option > DETERMINISTIC_FALLBACK flag > default (true)
    // When DETERMINISTIC_FALLBACK is enabled, default to deterministic mode (no LLM),
    // but an explicit useLLM option still takes precedence.
    const useLLM = options.useLLM !== undefined
      ? options.useLLM
      : !featureFlags.isEnabled(Feature.DETERMINISTIC_FALLBACK)
    heartbeat(useLLM ? "LLM planning call started" : "deterministic planning started")
    const plan = await planner.plan(target, defaultCreds ? { authState: "basic" } : undefined, {
      useLLM,
      onProgress: (event) => { if (typeof event !== "string") emit(event) },
    })
    heartbeat(`plan ready: ${plan.phases.length} phase(s)`)
    emit(`✓ Plan created: ${plan.phases.length} phase(s)`)

    // ── Self-healing degradation ──
    // Autonomous runs must survive a missing tool or a crashing phase: the
    // offending step is skipped, recorded here, and the remaining phases still
    // run. Interactive runs keep the fail-fast behaviour below.
    const autonomousRun =
      isAutonomousMode()
    const degradationEntries: DegradationEntry[] = []
    const degradations: string[] = []
    let blitzUsage: WorkflowRunResult["blitzUsage"]

    // ── Durable degradation writes (Phase 12.4 / P2) ──
    // Degradations recorded after a phase-boundary checkpoint (LLM fallback, a
    // failed verification stage, a self-healed phase failure) used to wait for
    // the *next* phase boundary. A hard termination in between lost them, and
    // the restarted run then read a clean history. These run-scoped flags and
    // the flush below make every new entry durable as soon as it is recorded,
    // through the same checkpoint writer the phase boundaries use.
    let ledgerCheckpointedOnce = false
    let runningPhaseId: string | null = null
    let persistenceFailed = false
    const persistenceErrors: string[] = []
    let persistError: Error | null = null
    const recordPersistenceFailure = (label: string, err: unknown) => {
      persistenceFailed = true
      const detail = `${label}: ${(err as Error).message}`
      persistenceErrors.push(detail)
      persistError = persistError ?? (err as Error)
      emit(`✗ Failed to persist results: ${detail}`)
      try {
        store.appendAuditLog(engagementId, "PERSISTENCE_FAILED", detail)
      } catch {
        // Store unavailable — the result below still reports the failure.
      }
    }
    const flushDegradationLedger = (label: string): void => {
      // Before the first phase-boundary checkpoint there is nothing a flush
      // could add: the entries travel with that checkpoint.
      if (!ledgerCheckpointedOnce) return
      const engagement = store.getEngagement(engagementId)
      if (!engagement) return
      // The phase currently executing is not durable work yet. Record it the
      // way the previous checkpoint did (not started) so a restart retries it
      // instead of treating it as an interrupted state-changing action.
      const phases = Array.from(phaseRecords.values()).map((record) =>
        record.id === runningPhaseId
          ? { ...record, status: "PENDING" as const, startedAt: undefined, completedAt: undefined, error: undefined }
          : record,
      )
      try {
        writeRunCheckpoint({
          store,
          engagement,
          plan,
          phases,
          target,
          roles: credStore.listRoles(),
          findings: allFindings,
          toolCalls: Math.max(phases.length, 1),
          startedAt: runStartedAt,
          limits: runLimits,
          replanUsage: { rule: replanCount, llm: llmReplanCount },
          degradationLedger: degradationEntries,
          actionDetails: { ...actionDetails },
        })
      } catch (err) {
        // A required ledger write that failed is never reported as a durable
        // one: the final outcome is FAILED through the persistence contract,
        // and the original execution detail stays in the ledger/audit.
        recordPersistenceFailure(`degradation ledger (${label})`, err)
      }
    }
    const recordDegradation = (
      kind: string,
      detail: string,
      options?: { phase?: string; source?: string },
    ) => {
      const structured = createDegradationEntry({
        engagementId,
        category: kind,
        reason: detail,
        phase: options?.phase,
        source: options?.source,
      })
      const existing = degradationEntries.find((entry) => entry.id === structured.id)
      if (existing) {
        // A phase retry or a per-agent repeat can surface the same fallback
        // more than once; do not double-count, and never downgrade critical.
        if (isCriticalDegradation(structured) && !isCriticalDegradation(existing)) {
          existing.criticality = "critical"
          existing.affectsFinalConfidence = true
        }
        return
      }
      degradationEntries.push(structured)
      // Persist the ledger before anything else in the execution path happens.
      // A termination right after the entry is recorded (before the report line
      // below, before the next phase checkpoint) must not lose it.
      flushDegradationLedger(structured.category)
      const entry = degradationString(structured)
      degradations.push(entry)
      emit(`⚠ Degraded (${structured.category}) — ${structured.reason}`)
      try {
        store.appendAuditLog(engagementId, "RUN_DEGRADED", entry)
      } catch {
        // Reporting is best-effort — it must never stop the assessment.
      }
    }
    if (plan.degradations && plan.degradations.length > 0) {
      // Phase 12.2: the planner drops a phase when no available tool provides
      // its required capability. The exact reason must reach the completion
      // gate as an explicit coverage limitation (`capability-missing` is a
      // gap, not a critical LLM/verification degradation), and it must match
      // the limitation resume records from the same checkpoint plan.
      for (const dropped of plan.degradations) {
        emit(`○ Phase skipped — ${dropped}`)
        try {
          store.appendAuditLog(engagementId, "PHASE_SKIPPED", dropped)
        } catch {
          // Audit logging is best-effort.
        }
        recordDegradation("capability-missing", dropped)
      }
    }

    if (defaultCreds) {
      for (const phase of plan.phases) {
        phase.config.credentials = defaultCreds
        // Full role map so a two-account verifier (playwright-bola) receives
        // attacker + victim even though the per-tool extra carries only the
        // default identity. buildCredsFile maps role names onto these.
        if (Object.keys(configuredRoles).length > 0) {
          phase.config.credentialRoles = configuredRoles
        }
      }
    }
    // Inject engagementId into all phase configs so the executor can
    // forward it to agentInit for hypothesis loading.
    for (const phase of plan.phases) {
      phase.config.engagementId = engagementId
    }

    // One logical ReAct execution per engagement run, shared by that run's phase
    // sessions. Written into the durable phase record before execution starts so
    // a restarted worker resumes the same execution instead of opening a second
    // one under the same engagement.
    const continuityId = `RUN-${engagementId}`.slice(0, 128)
    for (const phase of plan.phases) {
      phase.config.continuityId = continuityId
    }

    // One execution owner per engagement: acquire the lease BEFORE any phase
    // or task reconciliation/mutation. A competing runner must not alter the
    // active owner's task or execution rows before it is refused.
    const ownershipStore = asTaskStore(store)
    const ownerId = `runner-${process.pid}-${crypto.randomUUID()}`
    let engagementLease: EngagementLease | null = null
    const releaseOwnership = () => {
      engagementLease?.release()
      engagementLease = null
    }
    if (ownershipStore) {
      const acquired = acquireEngagementLease(ownershipStore, engagementId, ownerId, {
        onLost: (holder) => {
          emit(`⚠ Execution ownership lost to ${holder?.ownerId ?? "another process"} — stopping stale work`)
        },
      })
      if (!acquired.acquired) {
        const holder = acquired.holder
          ? `${acquired.holder.ownerId} (pid ${acquired.holder.pid ?? "?"}, ${acquired.holder.host ?? "unknown host"})`
          : "another owner"
        throw new Error(`Engagement ${engagementId} is already being executed by ${holder}`)
      }
      engagementLease = acquired.lease
    }

    // ── 5. Create phase records ──
    const phaseRecords = new Map<string, PhaseRecord>()
    for (const p of plan.phases) {
      const record: PhaseRecord = {
        id: p.phaseId,
        engagementId,
        name: p.name,
        status: "PENDING",
        capabilities: p.requiredCapabilities,
        executionMode: p.toolExecution ?? "sequential",
        replanCycle: p.replanCycle ?? false,
        continuityId,
      }
      phaseRecords.set(p.phaseId, record)
    }
    store.savePhases(engagementId, Array.from(phaseRecords.values()))

    // ── Runtime orchestration: phase tasks are the authoritative work units ──
    // Planned phases become persisted tasks. The scheduler, execution ledger
    // and completion contracts below act on these tasks in the real loop.
    let runtimeTaskStore: ITaskStore | null = asTaskStore(store)
    const phaseTasks = new Map<string, AssessmentTask>()
    if (runtimeTaskStore) {
      try {
        reconcileInterruptedTasks(runtimeTaskStore, engagementId)
        for (const [pid, task] of ensurePhaseTasks(runtimeTaskStore, { engagementId, plan })) {
          phaseTasks.set(pid, task)
        }
        // C4: reconcile the TS assessment ledger with the coordination
        // ledger at run start and record per-phase divergence. Read-only.
        const ledgerReconciliation = await reconcileTaskLedgersAtRunStart({ engagementId })
        if (ledgerReconciliation.report?.divergent) {
          const report = ledgerReconciliation.report
          const phaseSummary = (report.by_phase ?? [])
            .filter((bucket) => Number(bucket.divergence_count ?? 0) > 0)
            .map(
              (bucket) =>
                `${String(bucket.phase)}: ${Number(bucket.divergence_count ?? 0)} divergence(s)`,
            )
            .join("; ")
          emit(
            `⚠ Task ledger divergence for ${engagementId}: ${report.divergence_count} divergence(s)` +
              (phaseSummary ? ` (${phaseSummary})` : ""),
          )
          try {
            store.appendAuditLog(
              engagementId,
              "TASK_LEDGER_DIVERGENCE",
              JSON.stringify({
                divergence_count: report.divergence_count,
                phase_divergence_count: report.phase_divergence_count ?? 0,
                by_phase: (report.by_phase ?? []).filter(
                  (bucket) => Number(bucket.divergence_count ?? 0) > 0,
                ),
                divergences: report.divergences.slice(0, 20),
              }),
            )
          } catch {
            // audit logging is best-effort
          }
        } else if (ledgerReconciliation.error) {
          Log.Default.warn("task ledger reconciliation failed", {
            engagement: engagementId,
            error: ledgerReconciliation.error,
          })
          try {
            store.appendAuditLog(
              engagementId,
              "TASK_LEDGER_RECONCILIATION_FAILED",
              ledgerReconciliation.error.slice(0, 500),
            )
          } catch {
            // audit logging is best-effort
          }
        }
      } catch (taskInitErr) {
        // Fail closed: work must not be dispatched without a durable task queue.
        emit(`✗ Task queue initialization failed: ${(taskInitErr as Error).message}`)
        releaseOwnership()
        store.appendAuditLog(engagementId, "TASK_QUEUE_FAILED", `Task queue initialization failed: ${(taskInitErr as Error).message}`)
        throw taskInitErr
      }
    }

    // ── 5. Connect bridge & execute ──
    const allFindings: NormalizedFinding[] = []
    let executionError: Error | null = null
    let stopped = false
    // Set inside the try; read in the finally to record gate decisions.
    let approvalAuditExecutor: InProcessExecutor | undefined
    const phaseProvenance = new Map<string, PlannedPhaseProvenance>()
    const actionDetails: Record<string, CheckpointActionDetail> = {}
    // Replan cycles consumed by this run. Declared outside the execution `try`
    // so the finally-block checkpoint can record them: the budget bounds the
    // engagement, and a restart must inherit what was already spent instead of
    // receiving a fresh allowance.
    let replanCount = 0
    let llmReplanCount = 0
    // ── Phase 0: intelligence accounting (run scope, not try scope) ──
    // Every checkpoint must state what the intelligence did, not just what
    // the tools did. Counts accumulate here; INTEL_SUMMARY + audit-bundle.json
    // close the loop at the end of the run. Declared here so the return
    // below can read them even when the try block exits early.
    const intel = {
      hypothesesReceived: 0,
      hypothesesSynthesized: 0,
      hypothesesFired: 0,
      chainPlansFetched: 0,
      chainPlansApplied: 0,
      verificationsAttempted: 0,
      verificationsConfirmed: 0,
      goalsCreated: 0,
      goalsProven: 0,
    }
    interface RunGoal { id: string; objective: string; state: "open" | "proven"; provenBy?: string[] }
    const runGoals: RunGoal[] = [
      { id: `goal-${engagementId}`, objective: `substantiate assessment of ${target}`, state: "open" },
    ]
    intel.goalsCreated = 1
    // Carry the run target into the worker spawn env: a scope-authorized
    // loopback target needs ARGUS_ALLOW_INTERNAL_TARGETS=1 past the worker's
    // default-deny SSRF guard. Injected bridges (tests) keep their own env.
    const bridge = this.deps?.bridge ?? new WorkersBridge(workersPath, undefined, { target })
    // Store bridge reference for mcpVerifyFindings() to access
    this.executorBridge = bridge

    try {
      emit(`⠋ Connecting MCP workers...`)
      await bridge.connect()
      emit(`✓ MCP workers connected`)

      // ── Worker tool state → planner registry ──
      // The plan above was built from the static TypeScript registry, which
      // knows nothing about which tools the worker can actually run. Ask it
      // once here so disabled tools (no execution phase worker-side) and tools
      // whose binary is not installed stop being dispatched. Without this the
      // run collected a usage/flag error for every one of them.
      try {
        const workerTools = await bridge.getTools()
        const blocked = toolRegistry.setWorkerToolStatus(
          workerTools as unknown as import("./workflows/tool-registry").WorkerToolStatus[],
        )
        if (blocked.length > 0) {
          emit(`⚠ ${blocked.length} tool(s) the worker cannot run will be skipped`)
          store.appendAuditLog(
            engagementId,
            "TOOL_AVAILABILITY",
            blocked.map((b) => `${b.name}: ${b.reason}`).join("; "),
          )
        }
      } catch (toolStatusErr) {
        // Advisory: a worker that cannot list its tools must not fail the run.
        emit(`⚠ Could not read worker tool state (${(toolStatusErr as Error).message}) — scheduling unfiltered`)
      }

      // Phase 4.4.1: Acquire distributed lock before phase execution
      // In autonomous mode, fail hard if the lock can't be acquired (blocker 23)
      const lockedEngagement = await bridge.acquireEngagementLock(engagementId).catch(() => ({ acquired: false }))
      if (!lockedEngagement.acquired) {
        const isAutonomous = isAutonomousMode()
        if (isAutonomous) {
          throw new Error(
            `[Argus] ARGUS_AUTONOMOUS=1: Could not acquire distributed lock for engagement ${engagementId}. ` +
            `Distributed locking is required in autonomous mode to prevent concurrent assessments on the same target. ` +
            `Ensure Redis is running or disable autonomous mode.`
          )
        }
        emit(`⚠ Could not acquire distributed lock for ${engagementId} — proceeding without lock`)
      } else {
        emit(`✓ Distributed lock acquired for engagement`)
      }

      // Phase 4.1.3: On resume, query checkpoints and skip completed tools
      // Check if engagement was previously started (has phases)
      const existingPhases = store.getPhases(engagementId)
      const isResume = existingPhases.length > 0
      if (isResume) {
        emit(`⠋ Engagement has existing phases — checking checkpoints for resume`)
      }

      const confidenceEngine = this.deps?.confidenceEngine ?? new ConfidenceEngine()
      const executor = this.deps?.executor ?? new InProcessExecutor(toolRegistry, bridge, confidenceEngine, workflowRegistry)
      // Reachable from the `finally` block for the approval-decision audit below.
      approvalAuditExecutor = executor
      // Wire up tool config for drift detection, circuit-breaker config, and tool enable/disable
      const { ToolConfig } = await import("./config/tool-config")
      const toolConfig = await ToolConfig.load()
      toolRegistry.setConfig(toolConfig)
      executor.setToolConfig(toolConfig)
      // Seed the bridge's tool cache with the local registry for drift comparison
      // Cast is safe: setRegistryTools only introspects .name and .capabilities, both present on ToolDef
      bridge.setRegistryTools(toolRegistry.listTools() as unknown as import("./bridge/types").ToolDefinition[])
      executor.setFeatureFlags(featureFlags)
      executor.loadGates(plan.workflow)
      executor.setOnProgress((event) => { if (typeof event !== "string") emit(event) })
      if (options.blitz) {
        // One visible channel for every Blitz decision: the scan log, the
        // structured progress stream and the engagement audit log.
        executor.setBlitzMode(
          true,
          (activity) => {
            // A Blitz fallback is a real degradation of the run, not just a
            // TUI line: it must reach WorkflowRunResult.degradations. A
            // deliberate "no delegation" decision is not a degradation and is
            // emitted under a different kind.
            if (activity.kind === "degraded") {
              recordDegradation("blitz", `${activity.phase}: ${activity.message}`)
            }
            emit(activity.message)
            emit({
              type: "blitz_activity",
              phaseId: "",
              kind: activity.kind,
              message: activity.message,
              ...(activity.agentId ? { agentId: activity.agentId } : {}),
              ...(activity.role ? { role: activity.role } : {}),
            })
            try {
              store.appendAuditLog(engagementId, `BLITZ_${activity.kind.toUpperCase()}`, activity.message)
            } catch {
              // Audit logging is best-effort; the visible progress line stands.
            }
          },
          options.shouldStop,
        )
        emit("⚡ Blitz mode active — the phase supervisor decides delegation per phase")
        try {
          store.appendAuditLog(
            engagementId,
            "BLITZ_START",
            "Adaptive multi-agent execution requested; the LLM decides per-phase fan-out",
          )
        } catch {
          // Audit logging is best-effort.
        }
      }
      executor.setExecutionOptions({
        ...(options.cacheMode ? { cacheMode: options.cacheMode } : {}),
        ...(options.verbose ? { verbose: options.verbose } : {}),
      })
      const executedCapabilities = new Set<Capability>()
      const insertedPhaseIds = new Set<string>()
      const allHypotheses: Array<{ id: string; description: string; confidence: number; status: string; suggestedCapability?: string }> = []
      // Diagnostics the findings list alone cannot show: why phases skipped,
      // what tools errored. Accumulated across phases and fed to the replan
      // LLM so it can diagnose thin coverage instead of guessing blind.
      const diagSkipped: string[] = []
      const diagErrors: string[] = []
      const pushDiag = (arr: string[], s: string) => {
        const t = s.trim().replace(/\s+/g, " ").slice(0, 300)
        if (t && !arr.includes(t) && arr.length < 30) arr.push(t)
      }
      const targetType = detectTargetType(target)
      const authState = detectAuthState(target)
      for (const initialPhase of plan.phases) {
        phaseProvenance.set(initialPhase.phaseId, plannedPhaseProvenance(initialPhase, "plan"))
      }

      const refreshTaskForPhase = (phaseId: string): AssessmentTask | undefined => {
        if (!runtimeTaskStore) return undefined
        const known = phaseTasks.get(phaseId)
        const current = known ? runtimeTaskStore.getTask(engagementId, known.taskId) : undefined
        if (current) {
          phaseTasks.set(phaseId, current)
          return current
        }
        const fallback = runtimeTaskStore.listTasks(engagementId).find((task) => task.phaseId === phaseId)
        if (fallback) phaseTasks.set(phaseId, fallback)
        return fallback
      }
      const markPhaseTask = (
        phaseId: string,
        target: "COMPLETED" | "FAILED" | "SKIPPED" | "BLOCKED",
        reason: string,
      ): void => {
        if (!runtimeTaskStore) return
        const task = refreshTaskForPhase(phaseId)
        if (!task) return
        try {
          const updated = forceTaskStatus(runtimeTaskStore, engagementId, task.taskId, target, reason)
          if (updated) phaseTasks.set(phaseId, updated)
        } catch (taskErr) {
          try {
            store.appendAuditLog(engagementId, "TASK_STATUS_ERROR", `${phaseId}: ${(taskErr as Error).message}`)
          } catch { /* audit is best-effort */ }
        }
      }

      const schedulerConstraints = (fromIndex: number, taskCount?: number): ScheduleConstraints => {
        const remainingPhases = Math.max(1, plan.phases.length - Math.max(0, fromIndex))
        const unavailable: string[] = []
        const knowsTools = (toolRegistry.listTools?.() ?? []).length > 0
        if (knowsTools) {
          const caps = new Set<string>()
          for (const p of plan.phases.slice(Math.max(0, fromIndex))) {
            for (const cap of p.requiredCapabilities ?? []) caps.add(String(cap))
          }
          for (const cap of caps) {
            if ((toolRegistry.selectBest([cap] as any, targetType) ?? []).length === 0) unavailable.push(cap)
          }
        }
        return {
          concurrencyLimit: 1,
          maxTasksPerCycle: 1,
          budgetRemaining: taskCount ?? remainingPhases,
          unavailableCapabilities: unavailable,
          starvationAfterMs: 5 * 60 * 1000,
        }
      }
      const runtimeSchedule = (fromIndex: number) => {
        if (!runtimeTaskStore) return null
        const tasks = runtimeTaskStore.listTasks(engagementId)
        return selectSchedulableTasks(tasks, schedulerConstraints(fromIndex, tasks.length))
      }
      const schedulerNextPhaseIndex = (currentIndex: number): number => {
        if (!runtimeTaskStore) return currentIndex
        const schedule = runtimeSchedule(currentIndex)
        if (!schedule || schedule.eligible.length === 0) return currentIndex
        const eligibleIds = new Set(schedule.eligible.map((task) => task.taskId))
        for (let j = currentIndex; j < plan.phases.length; j++) {
          const candidate = plan.phases[j]
          const rec = phaseRecords.get(candidate.phaseId)
          if (rec && rec.status !== "PENDING") continue
          const task = phaseTasks.get(candidate.phaseId) ?? runtimeTaskStore.listTasks(engagementId).find((t) => t.phaseId === candidate.phaseId)
          if (task && eligibleIds.has(task.taskId)) return j
        }
        return currentIndex
      }

      const admitPendingDynamicTasks = (): void => {
        if (!runtimeTaskStore) return
        try {
          const admitted = admitDynamicTasks(runtimeTaskStore, {
            engagementId,
            plan,
            phaseRecords,
            phaseTasks,
            configurePhase: (dynamicPhase) => {
              if (defaultCreds) {
                if (Object.keys(configuredRoles).length > 0) {
                  dynamicPhase.config.credentialRoles = configuredRoles
                }
                dynamicPhase.config.credentials = defaultCreds
              }
              dynamicPhase.config.engagementId = engagementId
              dynamicPhase.config.continuityId = continuityId
              dynamicPhase.target = dynamicPhase.target || target
            },
          })
          if (admitted.length > 0) {
            for (const dynamicPhase of admitted) {
              phaseProvenance.set(dynamicPhase.phaseId, {
                source: "replan-rule",
                reason: "accepted dynamic recommendation task",
                by: "task-intake",
              })
            }
            store.savePhases(engagementId, Array.from(phaseRecords.values()))
            emit(`⠋ Admitted ${admitted.length} dynamic task(s) into the run plan`)
          }
        } catch (admitErr) {
          emit(`✗ Dynamic task admission failed: ${(admitErr as Error).message}`)
          recordPersistenceFailure("dynamic task admission", admitErr)
          throw admitErr
        }
      }

      let i = 0
      admitPendingDynamicTasks()
      while (i < plan.phases.length) {
        // Admit accepted dynamic recommendations as runnable phases. This is
        // orchestration of already-validated work, never intelligence reasoning.
        admitPendingDynamicTasks()
        if (engagementLease) engagementLease.assertOwned()
        if (runtimeTaskStore) {
          const scheduledIndex = schedulerNextPhaseIndex(i)
          if (scheduledIndex > i) {
            for (let skippedIndex = i; skippedIndex < scheduledIndex; skippedIndex++) {
              const skippedPhase = plan.phases[skippedIndex]
              const skippedTask = refreshTaskForPhase(skippedPhase.phaseId)
              if (!skippedTask) continue
              if (skippedTask.status === "PENDING" || skippedTask.status === "READY") {
                const reason = "not selected by the scheduler; higher-priority eligible work runs first"
                markPhaseTask(skippedPhase.phaseId, "BLOCKED", reason)
                const skippedRecord = phaseRecords.get(skippedPhase.phaseId)
                if (skippedRecord && skippedRecord.status === "PENDING") {
                  skippedRecord.status = "FAILED"
                  skippedRecord.completedAt = new Date().toISOString()
                  skippedRecord.error = `not scheduled: ${reason}`
                  store.savePhase(engagementId, skippedRecord)
                }
                recordDegradation("phase-failed", `${skippedPhase.name} not scheduled: ${reason}`, { phase: skippedPhase.name })
                pushDiag(diagErrors, `${skippedPhase.name}: not scheduled: ${reason}`)
              }
            }
            i = scheduledIndex
          }
        }
        const phase = plan.phases[i]
        const phaseName = phase.name

        if (options.shouldStop?.()) {
          stopped = true
          emit(`⚠ Stop requested — not starting phase ${phaseName}`)
          try {
            store.appendAuditLog(engagementId, "STOP_REQUESTED", `Stopped before phase ${phaseName}`)
          } catch {
            // Audit logging is best-effort — never block the stop.
          }
          for (let j = i; j < plan.phases.length; j++) {
            const pending = phaseRecords.get(plan.phases[j].phaseId)
            if (!pending || pending.status !== "PENDING") continue
            pending.status = "SKIPPED"
            pending.completedAt = new Date().toISOString()
            store.savePhase(engagementId, pending)
            markPhaseTask(plan.phases[j].phaseId, "SKIPPED", "run stopped before phase started")
          }
          break
        }

        emit({ type: "phase_start", phaseId: phase.phaseId, name: phaseName, total: plan.phases.length, phaseIndex: i })
        // A dead target used to burn every tool's full timeout in auth_detection
        // before reporting NETWORK_UNREACHABLE per tool. One cheap preflight
        // fails the phase in seconds; the tools never run, so nothing they
        // report can be misread as "no auth surface".
        if (phaseName === "auth_detection") {
          const alive = await targetResponds(target, 8000)
          if (!alive) {
            const msg = `Target ${target} unreachable (preflight: no HTTP response) — pausing dispatch, will not record negatives`
            emit(`⚠ Phase auth_detection: ${msg}`)
            pushDiag(diagErrors, msg)
            try {
              store.appendAuditLog(engagementId, "TARGET_UNREACHABLE", msg)
            } catch { /* best-effort */ }
            const rec = phaseRecords.get(phase.phaseId)
            if (rec) {
              rec.status = "FAILED"
              rec.completedAt = new Date().toISOString()
              rec.error = msg
              store.savePhase(engagementId, rec)
            }
            markPhaseTask(phase.phaseId, "FAILED", msg)
            recordDegradation("phase-failed", `auth_detection: target unreachable (preflight)`, { phase: "auth_detection" })
            i++
            continue
          }
        }
        // Phase 4.2.3: In degraded mode, skip LLM-driven phases but continue
        // with deterministic phases using cached tool results.
        if (bridge.supervisor.degraded && phase.toolExecution === "llm_driven") {
          emit(`⚠ Degraded mode — skipping LLM-driven phase ${phaseName}`)
          const degradedReason = "skipped (degraded mode, MCP worker unavailable)"
          store.appendAuditLog(engagementId, "DEGRADED_SKIP",
            `Skipped ${phaseName} (LLM-driven) — MCP worker in degraded mode`)
          pushDiag(diagSkipped, `${phaseName}: ${degradedReason}`)
          const degradedRecord = phaseRecords.get(phase.phaseId)
          if (degradedRecord) {
            degradedRecord.status = "SKIPPED"
            degradedRecord.completedAt = new Date().toISOString()
            degradedRecord.error = degradedReason
            store.savePhase(engagementId, degradedRecord)
          }
          markPhaseTask(phase.phaseId, "SKIPPED", degradedReason)
          recordDegradation("phase-skipped", `${phaseName}: ${degradedReason}`, { phase: phaseName })
          emit({ type: "phase_complete", phaseId: phase.phaseId, name: phaseName, findings: 0, status: "SKIPPED" })
          i++
          continue
        }

        // ── Self-healing: capability with no installed tool ──
        // Replan and chain phases are built without a tool-availability check,
        // and a worker can report a tool unusable after the plan exists.
        // Dispatching a call that cannot succeed only collects a usage error,
        // so the phase is skipped and the run continues.
        const capabilityGapNote = (cap: Capability): string => {
          const registry = toolRegistry as ToolRegistry & {
            describeCapabilityGap?: (c: Capability) => string
          }
          if (typeof registry.describeCapabilityGap === "function") {
            return registry.describeCapabilityGap(cap)
          }
          const providers = (toolRegistry.getToolsByCapability(cap) ?? []).map(t => t.name)
          return providers.length > 0
            ? `capability "${cap}" has no usable tool (providers: ${providers.join(", ")}) — skipped`
            : `no tool provides capability "${cap}" — skipped`
        }
        if (phase.toolExecution !== "llm_driven") {
          const runnable = toolRegistry.selectBest(phase.requiredCapabilities as any, targetType)
          // An empty selection only proves a capability gap when the registry
          // actually holds definitions. A registry that loaded nothing (a test
          // double, or a definitions file that failed to load) says nothing
          // about coverage, and skipping every phase would turn a broken
          // registry into a green-looking run.
          const registryKnowsTools = (toolRegistry.listTools?.() ?? []).length > 0
          if (runnable.length === 0 && registryKnowsTools) {
            // Missing coverage, not a broken phase: the reason names the
            // capability and the tools that would provide it. This used to be
            // gated on ARGUS_AUTONOMOUS, so an interactive/TUI run marked the
            // phase FAILED and the whole engagement Partial over a tool the
            // sandbox never had.
            const reason = phase.requiredCapabilities
              .map(cap => capabilityGapNote(cap))
              .join("; ")
            const skippedRecord = phaseRecords.get(phase.phaseId)
            if (skippedRecord) {
              skippedRecord.status = "SKIPPED"
              skippedRecord.completedAt = new Date().toISOString()
              skippedRecord.error = reason
              store.savePhase(engagementId, skippedRecord)
            }
            markPhaseTask(phase.phaseId, "SKIPPED", reason)
            emit({ type: "phase_complete", phaseId: phase.phaseId, name: phaseName, findings: 0, status: "SKIPPED" })
            emit(`○ Phase ${phaseName} skipped — ${reason}`)
            try {
              store.appendAuditLog(engagementId, "PHASE_SKIPPED", `${phaseName}: ${reason}`)
            } catch {
              // Audit logging is best-effort.
            }
            for (const cap of phase.requiredCapabilities) executedCapabilities.add(cap)
            pushDiag(diagSkipped, `${phaseName}: ${reason}`)
            i++
            continue
          }
        }

        // The scheduler decides whether this phase's task may run. A task that
        // already completed is never re-executed; an ineligible task is blocked
        // instead of reaching the executor.
        let activeTask: AssessmentTask | undefined
        if (runtimeTaskStore) {
          activeTask = refreshTaskForPhase(phase.phaseId)
          if (activeTask) {
            if (activeTask.status === "COMPLETED") {
              const doneRecord = phaseRecords.get(phase.phaseId)
              if (doneRecord && doneRecord.status !== "COMPLETED") {
                doneRecord.status = "COMPLETED"
                doneRecord.completedAt = doneRecord.completedAt ?? new Date().toISOString()
                store.savePhase(engagementId, doneRecord)
              }
              i++
              continue
            }
            if (
              activeTask.status === "FAILED" ||
              activeTask.status === "SKIPPED" ||
              activeTask.status === "CANCELLED"
            ) {
              activeTask = queueTaskForExecution(
                runtimeTaskStore,
                activeTask,
                "recovery re-queues a previously failed or skipped task",
              )
              phaseTasks.set(phase.phaseId, activeTask)
            }
            const schedule = runtimeSchedule(i) ?? selectSchedulableTasks(runtimeTaskStore.listTasks(engagementId), schedulerConstraints(i))
            if (!schedule.eligible.some((task) => task.taskId === activeTask!.taskId)) {
              const reason =
                schedule.blocked.find((entry) => entry.taskId === activeTask!.taskId)?.reason ??
                schedule.stoppedReason ??
                "task is not eligible"
              try {
                store.appendAuditLog(engagementId, "TASK_NOT_ELIGIBLE", `${phaseName}: ${reason}`)
              } catch { /* audit is best-effort */ }
              emit(`⚠ Task for phase ${phaseName} not eligible: ${reason}`)
              markPhaseTask(phase.phaseId, "BLOCKED", reason)
              const blockedRecord = phaseRecords.get(phase.phaseId)
              if (blockedRecord && blockedRecord.status === "PENDING") {
                blockedRecord.status = "FAILED"
                blockedRecord.completedAt = new Date().toISOString()
                blockedRecord.error = `not scheduled: ${reason}`
                store.savePhase(engagementId, blockedRecord)
              }
              recordDegradation("phase-failed", `${phaseName} not scheduled: ${reason}`, { phase: phaseName })
              pushDiag(diagErrors, `${phaseName}: not scheduled: ${reason}`)
              i++
              continue
            }
          }
        }

        emit(`⠋ Running phase ${i + 1}/${plan.phases.length}: ${phaseName}`)

        const record = phaseRecords.get(phase.phaseId)!
        const statusBeforeAttempt = record.status
        record.status = "RUNNING"
        record.startedAt = new Date().toISOString()
        runningPhaseId = phase.phaseId
        store.savePhase(engagementId, record)

        // ── Self-healing: a phase that throws ──
        // Autonomous runs retry once, then skip the phase so one broken
        // scanner cannot end the assessment. Interactive runs rethrow, which
        // the outer catch turns into a FAILED engagement (unchanged).
        let result: Awaited<ReturnType<InProcessExecutor["execute"]>> | undefined
        const maxAttempts = autonomousRun ? 2 : 1
        // Every attempt ends in exactly one terminal event (finished, failed,
        // cancelled, skipped). A "phase started" line with no terminal partner
        // must mean the process died, never that the outcome was mishandled.
        const failures: string[] = []
        let activeExecutionId: string | undefined
        let ledgerDuplicate = false
        let ledgerBlockedReason: string | undefined
        const sideEffecting = !phase.replanCycle && !["web_recon", "recon", "replan-manual", "vuln_scan", "auth_detection"].includes(phaseName)
        let planPersistenceFailure = false
        let recoveryResult: ReturnType<typeof decideRecovery> | undefined
        for (let attempt = 1; attempt <= maxAttempts; attempt++) {
          try {
            if (engagementLease) engagementLease.assertOwned()
            if (runtimeTaskStore && activeTask) {
              let begin: ReturnType<typeof beginTaskExecution>
              try {
                begin = beginTaskExecution(runtimeTaskStore, activeTask, {
                  idempotencyKey: `phase:${phase.phaseId}`,
                  workerIdentity: "workflow-runner",
                  sideEffecting,
                  // C2: total attempt budget persisted across resumes.
                  maxAttempts: resolveTaskMaxTotalAttempts(),
                })
              } catch (ledgerStartErr) {
                // Fail closed: never dispatch work without a durable attempt.
                planPersistenceFailure = true
                throw ledgerStartErr
              }
              if (!begin.started) {
                if (begin.action === "duplicate") {
                  ledgerDuplicate = true
                  // The ledger holds a completed attempt for this phase key.
                  // Do not upgrade a phase that was recorded FAILED/PARTIAL/
                  // SKIPPED to COMPLETED: no execution runs here, so the stored
                  // outcome must stay what it was (F-04).
                  const priorStatus = statusBeforeAttempt
                  result = {
                    phaseId: phase.phaseId,
                    status:
                      priorStatus === "FAILED"
                        ? "failed"
                        : priorStatus === "PARTIAL"
                          ? "partial"
                          : priorStatus === "SKIPPED"
                            ? "skipped"
                            : "completed",
                    findings: [],
                    artifacts: [],
                    errors: [],
                    durationMs: 0,
                  }
                  break
                }
                ledgerBlockedReason = begin.reason
                break
              }
              activeTask = begin.nextTask
              phaseTasks.set(phase.phaseId, activeTask)
              activeExecutionId = begin.record.executionId
            }
            Log.Default.info("phase started", {
              engagement: engagementId,
              phase: phase.phaseId,
              name: phaseName,
              target: phase.target,
              attempt,
              capabilities: phase.requiredCapabilities?.length ?? 0,
            })
            const taskBudgetMs = resolveTaskWallClockMs()
            const taskDeadlineAt = Date.now() + taskBudgetMs
            const deadlineReason = `Task ${phaseName} exceeded ${taskBudgetMs}ms wall-clock deadline`
            const phaseWithDeadline = {
              ...phase,
              config: { ...(phase.config ?? {}), deadlineAt: taskDeadlineAt },
            }
            result = await executor.execute(phaseWithDeadline)
            if (Date.now() > taskDeadlineAt) {
              result = {
                ...result,
                status: result.status === "completed" ? "failed" : result.status,
                errors: result.errors.includes(deadlineReason) ? result.errors : [...result.errors, deadlineReason],
              }
            }
            break
          } catch (execErr) {
            if (planPersistenceFailure) throw execErr
            const message = (execErr as Error).message
            failures.push(message)
            const failureClass = isTaskDeadlineError(message)
              ? "timeout"
              : classifyFailure({ message, sideEffecting })
            recoveryResult = decideRecovery(failureClass, {
              attemptCount: activeTask?.attemptCount ?? attempt,
              maxAttempts,
              sideEffecting,
            })
            if (runtimeTaskStore && activeTask && activeExecutionId) {
              try {
                completeTaskExecution(runtimeTaskStore, engagementId, activeExecutionId, {
                  status: isTaskDeadlineError(message)
                    ? "BLOCKED"
                    : recoveryResult.decision === "reconcile"
                      ? "UNKNOWN_OUTCOME"
                      : "FAILED",
                  failureClass,
                  failureDetail: message,
                  recoveryDecision: isTaskDeadlineError(message) ? "block" : recoveryResult.decision,
                })
                const targetTaskStatus = isTaskDeadlineError(message) || recoveryResult.decision === "reconcile" || recoveryResult.decision === "block"
                  ? "BLOCKED"
                  : "FAILED"
                const failedTask = forceTaskStatus(
                  runtimeTaskStore,
                  engagementId,
                  activeTask.taskId,
                  targetTaskStatus,
                  message,
                )
                if (failedTask) {
                  activeTask = failedTask
                  phaseTasks.set(phase.phaseId, activeTask)
                }
              } catch (ledgerErr) {
                emit(`✗ Could not record failed execution attempt: ${(ledgerErr as Error).message}`)
                recordPersistenceFailure("failed execution attempt", ledgerErr)
                throw ledgerErr
              }
              activeExecutionId = undefined
            }
            // A phase that threw out of the executor is a candidate internal
            // defect; classification and repair run asynchronously.
            reportInternalFailure({
              component: "argus.workflow-runner",
              error: execErr,
              operation: "phase.execute",
              phase: phase.phaseId,
              engagementId,
              evidence: { phaseName, attempt },
            })
            if (options.shouldStop?.()) {
              Log.Default.warn("phase cancelled", {
                engagement: engagementId,
                phase: phase.phaseId,
                name: phaseName,
                attempt,
                attempts: maxAttempts,
                error: message,
              })
              throw execErr
            }
            const willRetry =
              autonomousRun &&
              attempt < maxAttempts &&
              !isTaskDeadlineError(message) &&
              recoveryResult?.retry === true &&
              !recoveryResult.requiresHuman &&
              !recoveryResult.requiresReconciliation
            // Logged for both paths: an interactive run rethrows, and without
            // this the only trace of the failure would be the outer catch.
            Log.Default.warn("phase failed", {
              engagement: engagementId,
              phase: phase.phaseId,
              name: phaseName,
              attempt,
              attempts: maxAttempts,
              retry: willRetry,
              error: message,
            })
            if (!autonomousRun) {
              const failedRecord = phaseRecords.get(phase.phaseId)
              if (failedRecord && failedRecord.status === "RUNNING") {
                failedRecord.status = "FAILED"
                failedRecord.completedAt = new Date().toISOString()
                failedRecord.error = message
                store.savePhase(engagementId, failedRecord)
              }
              throw execErr
            }
            if (willRetry) {
              emit(
                `⚠ Phase ${phaseName} failed (${message}) — retrying (attempt ${attempt + 1}/${maxAttempts})`,
              )
              try {
                store.appendAuditLog(engagementId, "PHASE_RETRY", `${phaseName}: ${message}`)
              } catch {
                // Audit logging is best-effort.
              }
              continue
            }
            recordDegradation(
              "phase-failed",
              `${phaseName} failed and was skipped: ${message}`,
              { phase: phaseName },
            )
            emit({ type: "phase_error", phaseId: phase.phaseId, name: phaseName, error: message })
            const failedRecord = phaseRecords.get(phase.phaseId)
            if (failedRecord) {
              failedRecord.status = "FAILED"
              failedRecord.completedAt = new Date().toISOString()
              failedRecord.error = message
              store.savePhase(engagementId, failedRecord)
            }
            // Mark the capability executed so replanning does not immediately
            // queue the same failing work again (replan budget still bounds it).
            for (const cap of phase.requiredCapabilities) executedCapabilities.add(cap)
            insertedPhaseIds.add(phase.phaseId)
            pushDiag(diagErrors, `${phaseName}: executor threw: ${message}`)
            break
          }
        }
        if (!result) {
          if (ledgerBlockedReason) {
            const reason = ledgerBlockedReason
            emit(`⚠ Task for phase ${phaseName} blocked by the execution ledger: ${reason}`)
            markPhaseTask(phase.phaseId, "BLOCKED", reason)
            const blockedRecord = phaseRecords.get(phase.phaseId)
            if (blockedRecord && blockedRecord.status === "RUNNING") {
              blockedRecord.status = "FAILED"
              blockedRecord.completedAt = new Date().toISOString()
              blockedRecord.error = `execution blocked: ${reason}`
              store.savePhase(engagementId, blockedRecord)
            }
            recordDegradation("phase-failed", `${phaseName} blocked: ${reason}`, { phase: phaseName })
            pushDiag(diagErrors, `${phaseName}: blocked: ${reason}`)
          } else {
            const failedRecord = phaseRecords.get(phase.phaseId)
            if (failedRecord && failedRecord.status === "RUNNING") {
              failedRecord.status = "FAILED"
              failedRecord.completedAt = new Date().toISOString()
              failedRecord.error = failures.at(-1) ?? "execution failed"
              store.savePhase(engagementId, failedRecord)
              markPhaseTask(phase.phaseId, "FAILED", failedRecord.error)
              recordDegradation("phase-failed", `${phaseName} failed: ${failedRecord.error}`, { phase: phaseName })
              pushDiag(diagErrors, `${phaseName}: ${failedRecord.error}`)
            }
          }
          // The reason and the attempt count travel with the skip: "phase
          // skipped" alone cannot answer why, which is the question the log
          // exists to answer.
          Log.Default.warn("phase skipped", {
            engagement: engagementId,
            phase: phase.phaseId,
            name: phaseName,
            attempts: failures.length,
            reason: ledgerBlockedReason ?? failures.at(-1),
          })
          i++
          continue
        }

        Log.Default.info("phase finished", {
          engagement: engagementId,
          phase: phase.phaseId,
          name: phaseName,
          status: result.status,
          findings: result.findings?.length ?? 0,
          artifacts: result.artifacts?.length ?? 0,
          duration: result.durationMs ?? 0,
          errors: result.errors?.length ?? 0,
        })

        // The executor records Blitz fallbacks on the phase result. Surface them
        // at run level even when the observer channel was unavailable.
        for (const degradation of result.degradations ?? []) {
          recordDegradation("blitz", `${phaseName}: ${degradation}`, { phase: phaseName })
        }
        if (result.usage) {
          // The token meter is shared by all phases, so the latest report is the
          // run-wide total. Keep any phase's early-stop reason.
          const earlyStop =
            result.errors.find((e) => e.startsWith("Blitz stopped early")) ??
            blitzUsage?.earlyStop
          blitzUsage = {
            ...result.usage,
            ...(earlyStop ? { earlyStop } : {}),
          }
        }

        let phaseFindings = result.findings
        if (phaseFindings.length > 0) {
          // Step 1: Browser-based verification for subtypes with Playwright verifiers.
          // A failed verification stage is a critical analysis degradation, not
          // a silent clean run and not a lost phase: keep the phase findings and
          // record the failure in the durable ledger so a restart retains it.
          try {
            phaseFindings = await this.verifyFindings(
              phaseFindings,
              target,
              defaultCreds,
              engagementId,
              emit,
              {
                severityThreshold: options.verificationSeverityThreshold,
                xssDefaultPayload: options.xssDefaultPayload,
                xssInjection: options.xssInjection,
                credentialRoles: this.deps?.credStore?.getAllCredentials() ?? {},
              },
            )
          } catch (verificationErr) {
            const verificationMessage = (verificationErr as Error).message
            recordDegradation(
              "verification_degraded",
              `phase ${phaseName} verification failed: ${verificationMessage}`,
              { phase: phaseName },
            )
            emit(`⚠ Verification degraded for phase ${phaseName}: ${verificationMessage}`)
            try {
              store.appendAuditLog(
                engagementId,
                "VERIFICATION_DEGRADED",
                `Phase ${phaseName} verification failed: ${verificationMessage}`,
              )
            } catch {
              // Audit logging is best-effort — the ledger below is authoritative.
            }
          }

          // Step 2: MCP-based verification for HIGH+ findings using the Python
          // finding_verifier tool (HTTP-based: SQLi, XSS, Open Redirect).
          // This supplements browser verification with lightweight HTTP probes.
          await this.mcpVerifyFindings(
            phaseFindings,
            target,
            engagementId,
            emit,
          )

          // ── Phase 0 accounting + Phase 1.2 goal conclusion ──
          // Count what verification actually did, then conclude goals DURING
          // the run as evidence lands — not post-hoc. A goal is concluded only
          // when the finding carries the same proof the confidence engine needs
          // to call it CONFIRMED (reproduced + control or evidence artifact).
          // A bare `passed: true` is `suspected`: it counts as an attempt and
          // never as proof, so a probe cannot silently conclude an objective.
          const accounting = verificationAccounting(phaseFindings)
          intel.verificationsAttempted += accounting.attempted
          intel.verificationsConfirmed += accounting.confirmed
          for (const f of phaseFindings) {
            const conclusion = goalConclusionForFinding(f)
            if (!conclusion) continue
            if (!runGoals.some((g) => g.id === conclusion.id)) {
              runGoals.push(conclusion)
              intel.goalsCreated++
              intel.goalsProven++
              store.appendAuditLog(engagementId, "GOAL_PROVEN",
                `${conclusion.id} proven by finding ${f.id} (${f.subtype ?? "unknown subtype"}, severity ${f.severity}, proof ${f.verificationResult?.proofStatus ?? "unknown"})`)
              emit(`✓ Security goal proven: ${f.title}`)
            }
          }
        }

        // How many of this phase's observations were findings the run had not
        // already seen. The phase line reports both: "27,132 finding(s)" was a
        // raw observation count standing in for a store that held 92 unique
        // findings, which reads as 300x more work than was actually retained.
        let newFindingCount = 0
        for (const finding of phaseFindings) {
          // recon crawls a page and api_discovery crawls it again, so the same
          // finding arrives once per phase with its own id and the report (and
          // the total) counted it twice. Identity is what was found, where, by
          // which tool — the id says nothing.
          emit({ type: "finding", phaseId: phase.phaseId, severity: String(finding.severity), title: finding.title })
          // Promote confidence iteratively until no more promotions apply.
          // This cascades: MEDIUM→HIGH→VERIFIED→CONFIRMED in a single pass
          // only when a verification reproduced the issue with real proof;
          // metadata and a bare pass stop at HIGH (Stage 4.1).
          // Each promote() call advances at most one tier.
          let promoted = confidenceEngine.promote(finding)
          while (promoted !== finding.confidence) {
            finding.confidence = promoted
            promoted = confidenceEngine.promote(finding)
          }
          // One entry per distinct finding, with the promoted confidence — the
          // same identity the resume path uses, so a resumed phase cannot report
          // what was already collected a second time.
          if (mergeFinding(allFindings, { ...finding, confidence: promoted })) newFindingCount++
        }

        let phaseStatus: PhaseRecord["status"] = result.status === "failed" ? "FAILED" : result.status === "partial" ? "PARTIAL" : result.status === "skipped" ? "SKIPPED" : "COMPLETED"

        // Evidence-aware runtime completion: a task with a completion
        // contract only completes when its evidence and verification
        // requirements are satisfied. Missing evidence downgrades the phase so
        // the assessment cannot report clean completion.
        if (runtimeTaskStore && activeTask && activeExecutionId) {
          try {
            const evidenceRecords = taskEvidenceFromFindings(
              engagementId,
              activeTask.taskId,
              activeExecutionId,
              phaseFindings,
            )
            const dependencyStatuses: Record<string, AssessmentTask["status"]> = {}
            for (const task of runtimeTaskStore.listTasks(engagementId)) {
              dependencyStatuses[task.taskId] = task.status
            }
            const evaluation = evaluateCompletionContract(
              activeTask.completionContract,
              { ...activeTask, status: "RUNNING" },
              evidenceRecords,
              dependencyStatuses,
            )
            const mergedEvidence = [...new Set([
              ...(activeTask.evidenceReferences ?? []),
              ...evidenceRefs(evidenceRecords),
            ])]
            if (!evaluation.satisfied) {
              const reason = `completion contract not satisfied: ${evaluation.missing.join("; ")}`
              if (phaseStatus === "COMPLETED" || phaseStatus === "PARTIAL") phaseStatus = "PARTIAL"
              result.errors.push(reason)
              try {
                store.appendAuditLog(engagementId, "TASK_COMPLETION_BLOCKED", `${phaseName}: ${reason}`)
              } catch { /* audit is best-effort */ }
              recordDegradation("phase-partial", `${phaseName}: ${reason}`, { phase: phaseName })
              completeTaskExecution(runtimeTaskStore, engagementId, activeExecutionId, {
                status: "FAILED",
                failureClass: "verification_failure",
                failureDetail: reason,
                recoveryDecision: "fail",
                evidenceReferences: mergedEvidence,
              })
              const failedTask = forceTaskStatus(
                runtimeTaskStore,
                engagementId,
                activeTask.taskId,
                "FAILED",
                reason,
              )
              if (failedTask) phaseTasks.set(phase.phaseId, failedTask)
            } else {
              activeTask = runtimeTaskStore.saveTask({
                ...activeTask,
                evidenceReferences: mergedEvidence,
                updatedAt: new Date().toISOString(),
              })
              phaseTasks.set(phase.phaseId, activeTask)
              // The ledger records the outcome the phase actually reached. A
              // FAILED or PARTIAL phase must never be persisted as a COMPLETED
              // execution: the duplicate-key short-circuit reads that status
              // and would launder the phase to COMPLETED on resume (F-04).
              const deadlineReasonHit = result.errors.find(isTaskDeadlineError)
              if (deadlineReasonHit) {
                phaseStatus = "FAILED"
                result.errors.push(deadlineReasonHit)
              }
              completeTaskExecution(runtimeTaskStore, engagementId, activeExecutionId, {
                status: deadlineReasonHit
                  ? "BLOCKED"
                  : phaseStatus === "COMPLETED"
                    ? "COMPLETED"
                    : phaseStatus === "SKIPPED"
                      ? "SKIPPED"
                      : "FAILED",
                ...(deadlineReasonHit
                  ? { failureClass: "timeout" as const, failureDetail: deadlineReasonHit, recoveryDecision: "block" }
                  : phaseStatus === "PARTIAL" || phaseStatus === "FAILED"
                    ? { failureDetail: `phase ended ${phaseStatus}` }
                    : {}),
                resultReference: phase.phaseId,
                evidenceReferences: mergedEvidence,
              })
              const targetStatus = deadlineReasonHit
                ? "BLOCKED"
                : phaseStatus === "COMPLETED"
                  ? "COMPLETED"
                  : phaseStatus === "SKIPPED"
                    ? "SKIPPED"
                    : "FAILED"
              const updatedTask = forceTaskStatus(
                runtimeTaskStore,
                engagementId,
                activeTask.taskId,
                targetStatus,
                deadlineReasonHit
                  ? deadlineReasonHit
                  : phaseStatus === "COMPLETED"
                    ? "phase completed"
                    : `phase ended ${phaseStatus}`,
              )
              if (updatedTask) phaseTasks.set(phase.phaseId, updatedTask)
            }
          } catch (taskLedgerErr) {
            emit(`⚠ Task ledger update failed for ${phaseName}: ${(taskLedgerErr as Error).message}`)
            recordPersistenceFailure("task ledger", taskLedgerErr)
          }
        } else if (runtimeTaskStore && activeTask && ledgerDuplicate) {
          // The ledger already holds a completed attempt for this task. Keep
          // the task's status truthful when the phase did not complete.
          const replayStatus = phaseStatus === "COMPLETED" ? "COMPLETED" : phaseStatus === "SKIPPED" ? "SKIPPED" : "FAILED"
          const updatedTask = forceTaskStatus(
            runtimeTaskStore,
            engagementId,
            activeTask.taskId,
            replayStatus,
            phaseStatus === "COMPLETED"
              ? "execution already completed (idempotency key replay)"
              : `execution ledger replay ended ${phaseStatus}`,
          )
          if (updatedTask) phaseTasks.set(phase.phaseId, updatedTask)
        }

        const finalRecord = phaseRecords.get(phase.phaseId)!
        finalRecord.status = phaseStatus
        finalRecord.completedAt = new Date().toISOString()
        if (result.errors.length > 0) finalRecord.error = result.errors.join("; ")
        store.savePhase(engagementId, finalRecord)
        if (phaseStatus === "FAILED") {
          recordDegradation(
            "phase-failed",
            `${phaseName} failed and was skipped: ${result.errors.join("; ") || "no error detail"}`,
            { phase: phaseName },
          )
        } else if (phaseStatus === "PARTIAL") {
          recordDegradation(
            "phase-partial",
            `${phaseName} finished partially${result.errors.length > 0 ? `: ${result.errors.join("; ")}` : ""}`,
            { phase: phaseName },
          )
        } else if (phaseStatus === "SKIPPED") {
          recordDegradation(
            "phase-skipped",
            `${phaseName} was skipped${result.errors.length > 0 ? `: ${result.errors.join("; ")}` : ""}`,
            { phase: phaseName },
          )
        }

        // Stage 6.2 item 1: persist the approved plan, phase results, proof
        // status and budget usage at every phase boundary, so a restart resumes
        // this run instead of inventing a new one.
        actionDetails[phase.phaseId] = actionDetailForPhase(
          phaseProvenance.get(phase.phaseId) ?? plannedPhaseProvenance(phase, "replan"),
          phaseStatus,
          result.actionRecords ?? [],
        )
        lastWorkerBudget = (await saveRunCheckpoint({
          store,
          engagement: store.getEngagement(engagementId)!,
          bridge,
          plan,
          phases: Array.from(phaseRecords.values()),
          target,
          roles: credStore.listRoles(),
          findings: allFindings,
          toolCalls: i + 1,
          startedAt: runStartedAt,
          limits: runLimits,
          replanUsage: { rule: replanCount, llm: llmReplanCount },
          degradationLedger: degradationEntries,
          actionDetails: { ...actionDetails },
        })) ?? lastWorkerBudget
        // From here on a degradation recorded between phase boundaries must be
        // flushed immediately; this checkpoint is the last durable boundary.
        ledgerCheckpointedOnce = true
        runningPhaseId = null

        // Durable progress. Findings used to be written once, after the last
        // phase, so a restart mid-run resumed with an empty database and the
        // next phase started from nothing. Writing them at every phase
        // boundary means a resumed run keeps everything already collected.
        try {
          store.saveFindings(engagementId, allFindings)
        } catch (saveErr) {
          emit(`⚠ Could not persist findings after ${phaseName}: ${(saveErr as Error).message}`)
        }

        const findingCount = phaseFindings.length
        const errorCount = result.errors.length
        // Raw observations and retained findings are different numbers; say so
        // instead of letting one masquerade as the other.
        const findingLabel =
          newFindingCount === findingCount
            ? `${findingCount} finding(s)`
            : `${newFindingCount} new finding(s) from ${findingCount} observation(s)`
        for (const e of result.errors.slice(0, 5)) {
          if (phaseStatus === "SKIPPED") pushDiag(diagSkipped, `${phaseName}: ${e}`)
          else pushDiag(diagErrors, `${phaseName}: ${e}`)
        }
        if (phaseStatus === "SKIPPED") {
          // A clean skip: the phase could not run and said why. It must not be
          // emitted as a phase_error, which the TUI treats as partial coverage.
          emit({ type: "phase_complete", phaseId: phase.phaseId, name: phaseName, findings: findingCount, status: phaseStatus })
          emit(`○ Phase ${phaseName} skipped — ${result.errors.join("; ") || "no work to do"}`)
        } else if (phaseStatus === "FAILED") {
          emit({ type: "phase_error", phaseId: phase.phaseId, name: phaseName, error: result.errors.join("; ") })
          emit(`⚠ Phase ${phaseName}: ${findingLabel}, ${errorCount} error(s)`)
        } else if (phaseStatus === "PARTIAL") {
          emit({ type: "phase_complete", phaseId: phase.phaseId, name: phaseName, findings: findingCount, status: phaseStatus })
          emit({ type: "phase_error", phaseId: phase.phaseId, name: phaseName, error: result.errors.join("; ") })
          emit(`⚠ Phase ${phaseName}: ${findingLabel}, ${errorCount} error(s)`)
        } else {
          emit({ type: "phase_complete", phaseId: phase.phaseId, name: phaseName, findings: findingCount, status: phaseStatus })
          emit(`✓ Phase ${phaseName}: ${findingLabel}`)
        }

        for (const cap of phase.requiredCapabilities) {
          executedCapabilities.add(cap)
        }
        insertedPhaseIds.add(phase.phaseId)

        // Accumulate hypotheses from hybrid phases for replan decisions
        if (result.hypotheses && result.hypotheses.length > 0) {
          let fresh = 0
          for (const h of result.hypotheses) {
            if (!allHypotheses.some((existing) => existing.id === h.id)) {
              allHypotheses.push(h)
              fresh++
            }
          }
          intel.hypothesesReceived += fresh
        }
        // Deterministic synthesis: the worker loads hypotheses from Postgres
        // (absent in CLI runs) and nothing ever wrote any, so the consumer
        // sat idle. Synthesize falsifiable hypotheses from actionable
        // findings here so the decision loop always has something to act on.
        // Runs BEFORE the replan block below so fresh hypotheses steer it.
        {
          const fresh = synthesizeHypotheses(allFindings, executedCapabilities)
          let added = 0
          for (const h of fresh) {
            if (!allHypotheses.some((existing) => existing.id === h.id)) {
              allHypotheses.push(h)
              added++
            }
          }
          if (added > 0) {
            intel.hypothesesSynthesized += added
            store.appendAuditLog(engagementId, "HYPOTHESIS_SYNTHESIZED",
              `${added} hypothese(s) synthesized from ${phaseName} findings: ` +
              fresh.slice(0, 5).map((h) => `${h.id}(${h.suggestedCapability})`).join("; "))
          }
        }

        // ── Phase 1.2: LLM-Driven Replanning — feed findings back ──
        // After each phase completes, signal completion to the Python MCP worker
        // so the LLM can analyze accumulated findings and suggest next capabilities.
        // This is best-effort — failures don't block the assessment.
        // Collect LLM suggestions for the planner's replan() method below.
        let llmSuggestedCapabilities: string[] | undefined
        let llmReasoningText: string | undefined
        // Phase 12 / DEF-017: deterministic runs never ask the LLM worker to
        // analyse phase completion. The call used to run every phase and wait
        // for a 20 s provider timeout before the deterministic fallback.
        if (!useLLM) {
          store.appendAuditLog(
            engagementId,
            "PHASE_COMPLETE_SKIPPED",
            `Phase ${phaseName}: deterministic mode — no LLM phase analysis requested`,
          )
        }
        try {
          const phaseCompleteResult = useLLM ? await bridge.phaseComplete({
            engagement_id: engagementId,
            phase: phaseName,
            target,
            findings: allFindings.map((f) => ({
              type: f.subtype?.toUpperCase() ?? "UNKNOWN",
              subtype: f.subtype,
              severity: f.severity >= 4 ? "CRITICAL" : f.severity === 3 ? "HIGH" : f.severity === 2 ? "MEDIUM" : f.severity === 1 ? "LOW" : "INFO",
              title: f.title,
              endpoint: f.url ?? f.description?.match(/(https?:\/\/[^\s]+)/)?.[1] ?? "",
              confidence: f.confidence,
            })),
          }) : null

          // Log fallback (degraded) status from the Python side (blocker 16).
          // Phase 12.1 / DEF-016: the event must also reach the run-level
          // degradation collector, or the completion gate cannot see that
          // critical analysis was placeholder output and reports COMPLETED.
          if (phaseCompleteResult?.fallback) {
            emit(`⚠ LLM unavailable for phase analysis — using fallback phase progression`)
            recordDegradation(
              "llm",
              `phase ${phaseName} complete feedback used fallback (LLM unavailable): ${phaseCompleteResult.reasoning.slice(0, 200)}`,
              { phase: phaseName },
            )
            store.appendAuditLog(engagementId, "PHASE_COMPLETE_FALLBACK",
              `Phase ${phaseName} complete feedback used fallback (LLM unavailable): ${phaseCompleteResult.reasoning.slice(0, 200)}`)
          }

          if (phaseCompleteResult && !phaseCompleteResult.stop && phaseCompleteResult.next_capabilities.length > 0) {
            store.appendAuditLog(engagementId, "PHASE_COMPLETE_LLM",
              `Phase ${phaseName} complete — LLM suggests ${phaseCompleteResult.next_capabilities.join(", ")}: ${phaseCompleteResult.reasoning.slice(0, 200)}`)
            emit(`⠋ LLM analysis: phase ${phaseName} complete — suggested next: ${phaseCompleteResult.next_capabilities.join(", ")}`)

            // ── LLM-Driven Replanning ──
            // Instead of creating phases inline, pass the LLM suggestions to the
            // planner's replan() method below. This ensures all replan decisions
            // (deduplication, attack chain merging, MAX_REPLANS budget, and tool
            // selection) go through the same single code path in WorkflowPlanner.
            llmSuggestedCapabilities = phaseCompleteResult.next_capabilities
            llmReasoningText = phaseCompleteResult.reasoning
          }

          // If the next phase is llm_driven, wire accumulated findings as previousPhaseResults
          // so the hybrid executor's agentInit call receives context about past findings.
          const nextPhase = plan.phases[i + 1]
          if (nextPhase && nextPhase.toolExecution === "llm_driven") {
            nextPhase.previousPhaseResults = (nextPhase.previousPhaseResults ?? []).concat([{
              phaseId: phase.phaseId,
              status: phaseStatus === "FAILED" ? "failed" : phaseStatus === "PARTIAL" ? "partial" : "completed",
              findings: allFindings.filter(f => !f.verificationResult || f.verificationResult.passed),
              artifacts: [],
              errors: result.errors,
              durationMs: Date.now() - startTime,
            }])
          }
        } catch (err) {
          // Phase complete feedback is best-effort — don't block the assessment
          emit(`⚠ Phase complete feedback failed (non-blocking): ${(err as Error).message}`)
        }

        if (!phase.replanCycle) {
          // ── Fetch attack graph chains from Python worker ──
          // Build the attack graph from accumulated findings to detect
          // vulnerability chains that suggest exploitation phases.
          let chainPlans: import("./planner/types").ChainPhasePlan[] | undefined
          try {
            const agResult = await bridge.getAttackGraph({
              engagement_id: engagementId,
              findings: allFindings.map((f) => ({
                type: f.subtype?.toUpperCase() ?? "UNKNOWN",
                severity: f.severity >= 4 ? "CRITICAL" : f.severity === 3 ? "HIGH" : f.severity === 2 ? "MEDIUM" : f.severity === 1 ? "LOW" : "INFO",
                endpoint: f.url ?? f.description?.match(/(https?:\/\/[^\s]+)/)?.[1] ?? "",
                source_tool: f.source ?? "",
                confidence: f.confidence ? f.confidence / 5 : 0.5,
              })),
            })
            if (agResult.chain_plans && agResult.chain_plans.length > 0) {
              intel.chainPlansFetched += agResult.chain_plans.length
              chainPlans = agResult.chain_plans
              emit(`⠋ Attack graph: ${agResult.chains.length} chain(s) detected, ${agResult.chain_plans.length} exploitation phase(s) available`)
              store.appendAuditLog(engagementId, "ATTACK_GRAPH",
                `Detected ${agResult.chains.length} chain(s), ${agResult.chain_plans.length} exploitation plan(s)`)
            }

            // ── Fetch full attack graph snapshot for frontend visualization ──
            // Runs alongside the chain detection above but returns the complete
            // to_snapshot_dict() output with node/edge/risk data for the SVG visualizer.
            // Best-effort: failures don't block the assessment.
            try {
              const snapshot = await bridge.getAttackGraphSnapshot({
                engagement_id: engagementId,
                findings: allFindings.map((f) => ({
                  type: f.subtype?.toUpperCase() ?? "UNKNOWN",
                  severity: f.severity >= 4 ? "CRITICAL" : f.severity === 3 ? "HIGH" : f.severity === 2 ? "MEDIUM" : f.severity === 1 ? "LOW" : "INFO",
                  endpoint: f.url ?? f.description?.match(/(https?:\/\/[^\s]+)/)?.[1] ?? "",
                  source_tool: f.source ?? "",
                  confidence: f.confidence ? f.confidence / 5 : 0.5,
                })),
              })
              // Emit the snapshot as a structured progress event so the TUI's
              // scan-store can store it and render the AttackGraphVisualizer.
              emit({
                type: "attack_graph_update",
                engagementId,
                snapshot,
              })
            } catch (snapErr) {
              // Snapshot fetch is best-effort — visualizer just won't update
              emit(`⚠ Attack graph snapshot failed (non-blocking): ${(snapErr as Error).message}`)
            }
          } catch (err) {
            // Attack graph is best-effort — don't block replanning if it fails
            emit(`⚠ Attack graph fetch failed (non-blocking): ${(err as Error).message}`)
          }

          const replanCtx: PlannerContext = {
            target,
            targetType,
            authState,
            findings: allFindings,
            executedCapabilities,
            insertedPhases: insertedPhaseIds,
            replanCount,
            // The same effective numbers the checkpoint records: the planner
            // must spend exactly the allowance a restart will inherit.
            maxReplans: effectiveMaxReplans,
            llmMaxReplans: effectiveLlmMaxReplans,
            llmReplanCount,
            hypotheses: allHypotheses.length > 0 ? allHypotheses : undefined,
            chainPlans,
            llmSuggestedCapabilities,
            llmReasoning: llmReasoningText,
            // Skills already attached to earlier phases stay on the checkpoint;
            // replanning must not re-select the same document for later work.
            usedSkillIds: collectSkillIds(plan.phases),
            executionDiagnostics: {
              skippedReasons: [...diagSkipped].slice(-10),
              toolErrors: [...diagErrors].slice(-10),
              authState: String(authState),
              credsConfigured: Boolean(defaultCreds),
              interactive: Boolean(process.stdout?.isTTY),
            },
            onProgress: (event) => { if (typeof event !== "string") emit(event) },
          }
          const replanPhases = await planner.replan(replanCtx)
          replanCount = replanCtx.replanCount
          llmReplanCount = replanCtx.llmReplanCount ?? 0

          if (replanPhases && replanPhases.length > 0) {
            emit(`⠋ Replanning: ${replanPhases.length} new phase(s) from accumulated findings`)
            store.appendAuditLog(engagementId, "REPLAN_INSERT",
              `Inserting ${replanPhases.length} replan phase(s) at position ${i + 1}`)

            let insertOffset = 0
            for (const rp of replanPhases) {
              if (defaultCreds) {
                if (Object.keys(configuredRoles).length > 0) {
                  rp.config.credentialRoles = configuredRoles
                }
                rp.config.credentials = defaultCreds
              }
              rp.config.engagementId = engagementId
              for (const cap of rp.requiredCapabilities) {
                executedCapabilities.add(cap)
              }
              plan.phases.splice(i + 1 + insertOffset, 0, rp)
              insertOffset++
              plan.errorRecovery[rp.phaseId] = rp.errorRecovery ?? "retry_once_then_skip"
              rp.errorRecovery = plan.errorRecovery[rp.phaseId]
              const prov = plannedPhaseProvenance(rp, "replan")
              phaseProvenance.set(rp.phaseId, prov)
              // Phase 0 accounting: which intelligence source actually caused
              // work. hypothesesFired counts inserted phases that exist
              // because of a hypothesis (honest attribution is tagged in the
              // planner); chainPlansApplied counts attack-graph children.
              if (prov.source === "replan-hypothesis") {
                intel.hypothesesFired++
                store.appendAuditLog(engagementId, "HYPOTHESIS_FIRED",
                  `Phase ${rp.name} inserted because of unverified hypothese(s): ${prov.reason}`)
                emit(`✓ Hypothesis fired: ${rp.name} — ${prov.reason}`)
              } else if (prov.source === "replan-chain") {
                intel.chainPlansApplied++
              }
              phaseRecords.set(rp.phaseId, {
                id: rp.phaseId,
                engagementId,
                name: rp.name,
                status: "PENDING",
                capabilities: rp.requiredCapabilities,
                executionMode: rp.toolExecution ?? "sequential",
                replanCycle: true,
              })
              if (runtimeTaskStore) {
                try {
                  const rpTask = createPhaseTask(runtimeTaskStore, engagementId, rp, i + insertOffset)
                  phaseTasks.set(rp.phaseId, rpTask)
                } catch (taskErr) {
                  emit(`⚠ Could not create task for replanned phase ${rp.name}: ${(taskErr as Error).message}`)
                }
              }
            }
            if (runtimeTaskStore) {
              syncPhaseTaskPriorities(runtimeTaskStore, engagementId, plan)
            }
            store.savePhases(engagementId, Array.from(phaseRecords.values()))

            // The crash window: a hard termination between this replan and the
            // next phase boundary used to leave the previous checkpoint on
            // disk — stale counters, no inserted phases — so a restart forgot
            // the work and re-spent the allowance. Write the complete
            // post-replan state now, synchronously, from the worker ledger the
            // run already has: no RPC may sit between the decision and its
            // durable record. A storage failure is raised, not swallowed, so
            // the run fails instead of continuing unrecorded.
            writeRunCheckpoint({
              store,
              engagement: store.getEngagement(engagementId)!,
              plan,
              phases: Array.from(phaseRecords.values()),
              target,
              roles: credStore.listRoles(),
              findings: allFindings,
              toolCalls: i + 1,
              startedAt: runStartedAt,
              limits: runLimits,
              replanUsage: { rule: replanCount, llm: llmReplanCount },
              degradationLedger: degradationEntries,
              actionDetails: { ...actionDetails },
              workerBudget: lastWorkerBudget,
            })
            ledgerCheckpointedOnce = true
            store.appendAuditLog(engagementId, "REPLAN_CHECKPOINT",
              `Persisted ${replanPhases.length} inserted phase(s) with usage rule=${replanCount} llm=${llmReplanCount} before executing them`)
            emit({ type: "phase_replan", count: replanPhases.length })
          }
        }

        // Persist the phase boundary again after every phase-level degradation
        // event (LLM fallback, verification failure, phase status) is known.
        // Without this the checkpoint written before phaseComplete lost the
        // LLM fallback recorded right after it when the next phase crashed.
        writeRunCheckpoint({
          store,
          engagement: store.getEngagement(engagementId)!,
          plan,
          phases: Array.from(phaseRecords.values()),
          target,
          roles: credStore.listRoles(),
          findings: allFindings,
          toolCalls: i + 1,
          startedAt: runStartedAt,
          limits: runLimits,
          replanUsage: { rule: replanCount, llm: llmReplanCount },
          degradationLedger: degradationEntries,
          actionDetails: { ...actionDetails },
          workerBudget: lastWorkerBudget,
        })
        ledgerCheckpointedOnce = true

        admitPendingDynamicTasks()
        i++
      }
    } catch (error) {
      executionError = error as Error
      emit({ type: "scan_complete", totalFindings: allFindings.length })
      emit(`✗ Error: ${executionError.message}`)
      try {
        store.appendAuditLog(engagementId, "RUNNER_ERROR",
          `Workflow error: ${executionError.message}`)
      } catch {
        // Audit logging is best-effort — a storage failure must never mask the
        // original execution error (or skip the teardown below).
      }
    } finally {
      // Persist results, but never let a storage failure escape the finally:
      // the MCP worker is a child process whose pipes keep the event loop
      // alive, so skipping bridge.disconnect() hangs the whole CLI run.
      // Record every approval-gate decision. With ARGUS_AUTO_APPROVE=1 the
      // prompts are silent, so without this there is no evidence that the
      // destructive/privilege-escalation gates were consulted at all — which is
      // why their behaviour was unproven. Refusals are included, so a run with
      // ARGUS_DENY_DESTRUCTIVE=1 shows exactly what the gate blocked.
      try {
        const decisions = approvalAuditExecutor?.getApprovalDecisions() ?? []
        if (decisions.length > 0) {
          const refused = decisions.filter((d) => !d.approved)
          store.appendAuditLog(
            engagementId,
            "APPROVAL_DECISIONS",
            `${decisions.length} gate decision(s), ${refused.length} refused: ` +
              decisions.map((d) => `${d.kind}:${d.gate}=${d.approved ? "approved" : "refused"}(${d.source})`).join("; "),
          )
          emit(`✓ ${decisions.length} approval gate decision(s) recorded${refused.length > 0 ? `, ${refused.length} refused` : ""}`)
        }
      } catch (auditErr) {
        emit(`⚠ Could not record approval decisions: ${(auditErr as Error).message}`)
      }

      // Phase 12.2: every operation that must succeed before completion is
      // evaluated: findings/checkpoint writes, worker disconnection, final
      // status write and the RUN_OUTCOME completion audit. A late failure
      // recomputes the outcome as FAILED and persists it when the store is
      // still available. A true outer try/finally guarantees `disconnect()` is
      // attempted exactly once even if evidence calculation or reporting throws.
      let runOutcome: string = "FAILED"
      const disconnectState: { error: Error | null } = { error: null }
      const getDisconnectError = (): Error | null => disconnectState.error
      let disconnected = false
      let finalizedAfterDisconnect = false

      const attempt = async (label: string, write: () => void | Promise<void>) => {
        try {
          await write()
        } catch (err) {
          recordPersistenceFailure(label, err)
        }
      }
      const disconnectOnce = async () => {
        if (disconnected) return
        disconnected = true
        try {
          await bridge.disconnect()
        } catch (disconnectErr) {
          disconnectState.error = disconnectErr as Error
          emit(`✗ Worker disconnect failed: ${disconnectState.error.message}`)
        }
      }

      try {
        const records = Array.from(phaseRecords.values())

        // 1. Durable evidence (phases, findings and final checkpoint) before
        // teardown. Re-saving the full phase list at finalization makes the
        // persisted phase rows match the checkpoint/findings even if an
        // intermediate per-phase save was lost (observed: a 26-phase run whose
        // DB held only the first 15 rows / checkpoint at phase 4).
        await attempt("phases", () => store.savePhases(engagementId, records))
        await attempt("findings", () => store.saveFindings(engagementId, allFindings))
        await attempt("final checkpoint", async () => {
          lastWorkerBudget = (await saveRunCheckpoint({
            store,
            engagement: store.getEngagement(engagementId)!,
            bridge,
            plan,
            phases: records,
            target,
            roles: credStore.listRoles(),
            findings: allFindings,
            toolCalls: records.length,
            startedAt: runStartedAt,
            completedAt: new Date().toISOString(),
            limits: runLimits,
            replanUsage: { rule: replanCount, llm: llmReplanCount },
            degradationLedger: degradationEntries,
            actionDetails: { ...actionDetails },
          })) ?? lastWorkerBudget
        })

        // A run whose findings or checkpoint could not be recorded is never a
        // success. Keep the first (persistence) error before cleanup runs.
        if (persistError && !executionError) executionError = persistError

        // 2. Disconnect BEFORE the final outcome is computed and persisted, so
        // a disconnect failure cannot leave a stale COMPLETED status.
        await disconnectOnce()
        if (getDisconnectError() && !executionError) executionError = getDisconnectError()

        // 3. One authoritative goal ledger, identical to the one resume
        // derives from the persisted findings.
        const ledger = goalLedgerForFindings(allFindings, {
          id: `goal-${engagementId}`,
          objective: `substantiate assessment of ${target}`,
        })
        const priorAssessment = runGoals.find((goal) => goal.id === ledger.assessmentGoal.id)
        if (ledger.assessmentGoal.state === "proven" && priorAssessment?.state !== "proven") {
          try {
            store.appendAuditLog(
              engagementId,
              "GOAL_PROVEN",
              `${ledger.assessmentGoal.id} proven: all observed findings are terminal and every finding-level goal is proven`,
            )
          } catch {
            // Audit is best-effort here; outcome persistence is checked below.
          }
        }
        runGoals.length = 0
        runGoals.push(...ledger.goals.map((goal) => ({ ...goal })))
        intel.goalsCreated = ledger.goalsCreated
        intel.goalsProven = ledger.goalsProven

        // Phase 12 / DEF-019: the completion gate ties the final status to
        // what the run established.
        const computeOutcome = () => {
          const base = decideRunOutcome({
            executionError: executionError !== null,
            persistenceError: persistenceFailed,
            stopped,
            phaseStatuses: records.map((r) => ({ name: r.name, status: r.status })),
            degradations,
            degradationLedger: degradationEntries,
            findings: allFindings,
            verification: {
              attempted: intel.verificationsAttempted,
              confirmed: intel.verificationsConfirmed,
            },
            findingGoalsCreated: ledger.findingGoalsCreated,
            findingGoalsProven: ledger.findingGoalsProven,
            assessmentGoal: ledger.assessmentGoal.state,
          })
          if (!runtimeTaskStore) return base
          try {
            const taskSummary = summarizeTaskOutcomes(runtimeTaskStore.listTasks(engagementId))
            if (taskSummary.gaps.length === 0) return base
            const gaps = [...base.gaps, ...taskSummary.gaps]
            // A clean phase outcome is never allowed to hide a task-level
            // failure. When the phase gate already reports gaps, keep its more
            // precise status and append the task gaps.
            if (base.status === "COMPLETED" && taskSummary.status === "FAILED") {
              return { status: "FAILED" as const, gaps, reasons: [...base.reasons, "task outcome failed"] }
            }
            if (base.status === "COMPLETED" && taskSummary.status !== "COMPLETED") {
              return { status: "PARTIAL" as const, gaps, reasons: [...base.reasons, "task outcome partial"] }
            }
            return { ...base, gaps }
          } catch {
            return {
              status: "FAILED" as const,
              gaps: [...base.gaps, "task outcome summary unavailable"],
              reasons: [...base.reasons, "task outcome summary failed"],
            }
          }
        }
        const auditDetail = (outcome: ReturnType<typeof decideRunOutcome>) => {
          if (outcome.status !== "FAILED") {
            return `${outcome.status}${outcome.gaps.length > 0 ? `: ${outcome.gaps.join("; ")}` : ""}`
          }
          const reasons: string[] = []
          if (executionError) reasons.push(executionError.message)
          const disconnectErr = getDisconnectError()
          if (disconnectErr && executionError !== disconnectErr) {
            reasons.push(`worker disconnect failed — ${disconnectErr.message}`)
          }
          if (persistenceFailed) reasons.push(`persistence failed — ${persistenceErrors.join("; ")}`)
          return `FAILED: ${reasons.join("; ") || "execution error"}`
        }

        let outcome = computeOutcome()
        runOutcome = outcome.status
        await attempt("final status", () => store.updateStatus(engagementId, outcome.status))
        if (!persistenceFailed) {
          await attempt("outcome audit", () => store.appendAuditLog(
            engagementId,
            "RUN_OUTCOME",
            auditDetail(outcome),
          ))
        }
        if (persistenceFailed) {
          // A write that failed after the status was computed invalidates it.
          // Recompute as FAILED and try to record the truthful result; if the
          // store is gone, the returned result still reports the failure.
          outcome = computeOutcome()
          runOutcome = outcome.status
          await attempt("failed status", () => store.updateStatus(engagementId, outcome.status))
          await attempt("failure audit", () => store.appendAuditLog(
            engagementId,
            "RUN_OUTCOME",
            auditDetail(outcome),
          ))
        }
        finalizedAfterDisconnect = true

        // Auto-prune evidence at end of assessment (blocker 61). Best effort:
        // it never changes the outcome and cannot skip the finally below.
        try {
          const { EvidenceCollector } = await import("./evidence/collector")
          const { StoragePaths } = await import("./storage/paths")
          const { ConfigLoader } = await import("./config/loader")
          // The validated evidence settings decide what retention means, so a
          // configured retention_days actually bounds what is pruned.
          const collector = new EvidenceCollector(StoragePaths.evidenceDir, ConfigLoader.loadEvidenceConfig())
          const pruned = await collector.pruneEngagement(engagementId)
          if (pruned > 0) {
            emit(`✓ Pruned ${pruned} stale evidence file(s)`)
          }
        } catch (pruneErr) {
          emit(`⚠ Evidence prune skipped: ${(pruneErr as Error).message}`)
        }

        if (!executionError && !stopped) {
          // Report what was retained, not only what was observed: the store rolls
          // inventory noise up (a 782-URL crawl is one row), so the in-memory list
          // and the persisted findings are different numbers. The operator's
          // number is the one the report and the database agree on.
          let retained = allFindings.length
          try {
            retained = store.getFindings(engagementId).length
          } catch {
            // Store unavailable — fall back to the in-memory count rather than
            // claiming a number the database cannot back.
          }
          emit({ type: "scan_complete", totalFindings: retained, observations: allFindings.length })
        }
        if (degradations.length > 0) {
          emit(
            `⚠ Assessment ran degraded: ${degradations.length} step(s) skipped or failed — ${degradations.join(" | ")}`,
          )
        }
        // ── Phase 0 checkpoint: state what the intelligence did ──
        // Hypotheses received/synthesized/fired, chains fetched/applied,
        // verifications attempted/confirmed, goals created/proven.
        try {
          store.appendAuditLog(engagementId, "INTEL_SUMMARY",
            `hypotheses received=${intel.hypothesesReceived} synthesized=${intel.hypothesesSynthesized} fired=${intel.hypothesesFired}; ` +
            `chains fetched=${intel.chainPlansFetched} applied=${intel.chainPlansApplied}; ` +
            `verifications attempted=${intel.verificationsAttempted} confirmed=${intel.verificationsConfirmed}; ` +
            `goals created=${intel.goalsCreated} proven=${intel.goalsProven}`)
        } catch { /* best-effort */ }
        emit(`◆ Intelligence: ${intel.hypothesesReceived + intel.hypothesesSynthesized} hypothese(s) (${intel.hypothesesFired} fired), ` +
          `${intel.chainPlansFetched} chain(s) fetched (${intel.chainPlansApplied} applied), ` +
          `${intel.verificationsConfirmed}/${intel.verificationsAttempted} verified, ` +
          `${intel.goalsProven}/${intel.goalsCreated} goal(s) proven`)
        emit(`✓ Assessment ${executionError ? "failed" : stopped ? "stopped" : "complete"} (outcome: ${runOutcome})`)
      } catch (teardownErr) {
        // Evidence calculation or reporting failed. Keep the original error,
        // record FAILED where possible, and still disconnect in the finally.
        const err = teardownErr as Error
        emit(`✗ Teardown failed: ${err.message}`)
        if (!executionError) executionError = err
        runOutcome = "FAILED"
        try {
          store.updateStatus(engagementId, "FAILED")
          store.appendAuditLog(engagementId, "RUN_OUTCOME", `FAILED: teardown error — ${err.message}`)
        } catch {
          // Store unavailable — the result below still reports the failure.
        }
      } finally {
        await disconnectOnce()
        const lateDisconnectError = getDisconnectError()
        if (lateDisconnectError && !finalizedAfterDisconnect) {
          if (!executionError) executionError = lateDisconnectError
          runOutcome = "FAILED"
          try {
            store.updateStatus(engagementId, "FAILED")
            store.appendAuditLog(
              engagementId,
              "RUN_OUTCOME",
              `FAILED: worker disconnect failed — ${lateDisconnectError.message}`,
            )
          } catch {
            // Store unavailable — the result below reports the failure.
          }
        }
        if (persistError && !executionError) executionError = persistError
        releaseOwnership()
      }
    }

    // ── 8. Collate and return results ──
    return {
      engagementId,
      findings: allFindings.length,
      critical: allFindings.filter((f) => f.severity >= 4).length,
      high: allFindings.filter((f) => f.severity === 3).length,
      medium: allFindings.filter((f) => f.severity === 2).length,
      low: allFindings.filter((f) => f.severity === 1).length,
      info: allFindings.filter((f) => f.severity === 0).length,
      durationMs: Date.now() - startTime,
      success: !executionError && !stopped,
      stopped: stopped || undefined,
      ...(degradations.length > 0 ? { degradations } : {}),
      ...(blitzUsage ? { blitzUsage } : {}),
      error: executionError?.message,
      allFindings,
      intel: { ...intel },
      goals: runGoals.map((g) => ({ ...g })),
    }
  }

  /**
   * Autonomous assessment loop — runs the whole plan without operator
   * intervention. It plans and replans without the LLM (rule-based and
   * attack-graph chain plans only), and stops only when the cooperative
   * `shouldStop()` signal fires at a phase boundary or when scope enforcement
   * rejects the target.
   *
   * Scope enforcement (ARGUS_AUTONOMOUS=1 requires scope.mode=allowlist with
   * configured allowed_targets) is validated inside run(), so an out-of-scope
   * target still fails the engagement before any phase executes.
   *
   * Requires ARGUS_AUTONOMOUS=1.
   */
  async runAutonomous(
    options: Omit<WorkflowRunOptions, "useLLM" | "shouldStop"> & {
      shouldStop?: () => boolean
    },
  ): Promise<WorkflowRunResult> {
    const isAutonomous =
      isAutonomousMode()
    if (!isAutonomous) {
      throw new Error(
        "[Argus] ARGUS_AUTONOMOUS=1 must be set to run an autonomous assessment",
      )
    }

    return this.run({
      ...options,
      useLLM: false,
      shouldStop: options.shouldStop ?? (() => false),
    })
  }
}
