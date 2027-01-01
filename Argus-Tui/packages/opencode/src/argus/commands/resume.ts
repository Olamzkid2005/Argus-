import { WorkflowRegistry } from "../workflows/registry"
import { ToolRegistry } from "../workflows/tool-registry"
import { WorkflowPlanner } from "../planner/planner"
import { InProcessExecutor } from "../planner/executor"
import { WorkersBridge } from "../bridge/mcp-client"
import { EngagementStore } from "../engagement/store"
import type { IEngagementStore } from "../engagement/types"
import { CredentialStore } from "../engagement/credentials"
import { ConfidenceEngine } from "../engagement/confidence"
import { mergeFinding } from "../engagement/finding-identity"
import { ReportGenerator, persistedReportOptions } from "../reporting/generator"
import { canResume } from "../engagement/recovery"
import { decideRunOutcome } from "../engagement/completion-gate"
import { goalLedgerForFindings, verificationAccounting } from "../engagement/goal-conclusion"
import {
  createDegradationEntry,
  degradationString,
  isCriticalDegradation,
  restoreDegradationLedger,
  type DegradationEntry,
} from "../engagement/degradation-ledger"
import {
  buildCheckpoint,
  validateCheckpoint,
} from "../engagement/checkpoint"
import { scopeEntriesFor } from "../browser/scope-guard"
import { detectTargetType, detectAuthState } from "../planner/strategy"
import { Capability } from "../planner/capabilities"
import type { PhaseRecord } from "../engagement/types"
import type { NormalizedFinding } from "../shared/types"
import type { ProgressEvent } from "../shared/progress"
import type { PlannerContext } from "../planner/types"
import { homedir } from "os"
import { join } from "path"
import { PROJECT_ROOT } from "../shared/path"
import { degradationSummaryLines } from "../assessment/service"
import { cliProgress } from "./progress"
import { asTaskStore, type AssessmentTask, type ITaskStore } from "../orchestration/types"
import {
  admitDynamicTasks,
  createPhaseTask,
  ensurePhaseTasks,
  evidenceRefs,
  forceTaskStatus,
  queueTaskForExecution,
  reconcileInterruptedTasks,
  syncPhaseTaskPriorities,
  taskEvidenceFromFindings,
} from "../orchestration/runtime"
import { beginTaskExecution, completeTaskExecution } from "../orchestration/ledger"
import { classifyFailure, decideRecovery } from "../orchestration/failure"
import { evaluateCompletionContract, summarizeTaskOutcomes } from "../orchestration/completion"
import { selectSchedulableTasks, type ScheduleConstraints } from "../orchestration/scheduler"
import { acquireEngagementLease, type EngagementLease } from "../orchestration/ownership"

/**
 * Authenticated resume requires every `credential:<role>` reference saved in
 * the checkpoint to be present under the operator's current credential
 * namespace. Worker-observed `worker:<identity>` labels are provenance only
 * and cannot satisfy a protected secret reference.
 */
export function missingCredentialRefs(secretRefs: string[], availableRoles: string[]): string[] {
  const available = new Set(availableRoles)
  return secretRefs.filter((ref) => {
    if (!ref.startsWith("credential:")) return true
    const role = ref.slice("credential:".length)
    return role.length === 0 || !available.has(role)
  })
}

export async function resumeCommand(
  engagementId: string,
  options?: {
    workersPath?: string
    workflowsPath?: string
    useLLM?: boolean
    onProgress?: (event: ProgressEvent | string) => void
    storeOverride?: IEngagementStore
    /** Test seam: execute phases without spawning the MCP worker. */
    executorOverride?: Pick<
      InProcessExecutor,
      "loadGates" | "setOnProgress" | "execute"
    >
    bridgeOverride?: Pick<WorkersBridge, "connect" | "disconnect">
    /**
     * Test seam: replace the planner so a resumed run can be exercised without
     * an ambient LLM. Mirrors the `planner` seam `WorkflowRunner` already takes;
     * the real planner is the default in production.
     */
    plannerOverride?: Pick<WorkflowPlanner, "replan">
  },
): Promise<string> {
  const store = options?.storeOverride ?? new EngagementStore()
  const engagement = store.getEngagement(engagementId)
  // Same default as `assess`: the CLI prints progress to stderr, so a resumed
  // run's degraded steps reach the operator instead of disappearing into a
  // silent no-op callback.
  const emit = options?.onProgress ?? cliProgress

  if (!engagement) {
    return `Engagement not found: ${engagementId}`
  }

  if (!canResume(engagement)) {
    return `Engagement ${engagementId} cannot be resumed (status: ${engagement.status})`
  }

  // Execution ownership: one owner per engagement. A second concurrent resume
  // (another process, tab or worker) is refused instead of racing on the same
  // phase rows and checkpoint. The lease expires so a dead owner cannot lock
  // the engagement forever.
  const ownershipStore = asTaskStore(store)
  const ownerId = `resume-${process.pid}-${crypto.randomUUID()}`
  let engagementLease: EngagementLease | null = null
  const releaseOwnership = () => {
    engagementLease?.release()
    engagementLease = null
  }
  if (ownershipStore) {
    const acquired = acquireEngagementLease(ownershipStore, engagementId, ownerId, {
      onLost: (holder) => {
        emit(`⚠ Resume ownership lost to ${holder?.ownerId ?? "another process"} — stopping stale work`)
      },
    })
    if (!acquired.acquired) {
      const holder = acquired.holder ? `${acquired.holder.ownerId} (pid ${acquired.holder.pid ?? "?"}, ${acquired.holder.host ?? "unknown host"})` : "another owner"
      store.appendAuditLog(engagementId, "RESUME_OWNERSHIP_REFUSED", `Engagement is already owned by ${holder}`)
      return `Engagement ${engagementId} is already being executed by ${holder}. Wait for that run to finish or for its lease to expire before resuming.`
    }
    engagementLease = acquired.lease
  }

  const workflowsDir = options?.workflowsPath ?? join(PROJECT_ROOT, "Argus-Tui/packages/opencode/src/argus/workflows")
  const toolsPath = join(workflowsDir, "tool-definitions.yaml")

  // Load registries
  const workflowRegistry = new WorkflowRegistry(workflowsDir)
  workflowRegistry.loadAll()

  const toolRegistry = new ToolRegistry()
  toolRegistry.load(toolsPath)

  // Stage 6.2: resume the saved run, not a newly invented assessment. The
  // approved plan and its policy are loaded from the checkpoint; re-planning
  // here would let a restart change what the operator authorized.
  const checkpoint = store.getLatestCheckpoint(engagementId)
  if (!checkpoint) {
    releaseOwnership()
    store.updateStatus(engagementId, "PAUSED")
    store.appendAuditLog(engagementId, "RESUME_REFUSED",
      "No checkpoint exists for this engagement — nothing is known about the approved plan, so it cannot be resumed.")
    return `Engagement ${engagementId} has no saved checkpoint. It cannot be resumed without inventing a new assessment; start a fresh assessment instead.`
  }

  const workflowDef = workflowRegistry.getWorkflow(checkpoint.workflow)
  // `argus assess` builds its plan in memory and names the workflow
  // "assessment"; there is no YAML for it in the registry. Comparing against a
  // missing definition produced `workflow version mismatch: checkpoint 1,
  // current -1` and refused every assessment ever created, so an interrupted
  // run could never be continued. With no definition to contradict it, the
  // version recorded in the checkpoint is the authority.
  const currentWorkflowVersion = workflowDef?.version ?? checkpoint.workflowVersion
  const currentScope = scopeEntriesFor(engagement.target)
  const validation = validateCheckpoint(checkpoint, {
    currentWorkflowName: checkpoint.workflow,
    currentWorkflowVersion,
    currentScope,
  })

  if (!validation.ok) {
    releaseOwnership()
    store.updateStatus(engagementId, "PAUSED")
    store.appendAuditLog(
      engagementId,
      "RESUME_REFUSED",
      `Checkpoint rejected: ${validation.reasons.join("; ")}`,
    )
    return `Engagement ${engagementId} cannot be resumed: ${validation.reasons.join("; ")}`
  }

  // A checkpoint written before "never started" was distinguished from "in
  // flight" marks every pending phase as in flight, which paused every restart
  // whose later phases were state-changing: the run could never be continued.
  // The stored phase rows are durable and say whether a phase ever started, and
  // a phase that never started cannot have left the target in an ambiguous
  // state. Ids with no matching phase row stay blocked (conservative).
  const storedPhases = store.getPhases(engagementId)
  const neverStarted = new Set(
    storedPhases.filter((p) => !p.startedAt).map((p) => p.id),
  )
  if (neverStarted.size > 0 && validation.blockedActionIds.length > 0) {
    const stillBlocked = validation.blockedActionIds.filter((id) => !neverStarted.has(id))
    if (stillBlocked.length !== validation.blockedActionIds.length) {
      store.appendAuditLog(
        engagementId,
        "RESUME_UNBLOCKED_PENDING",
        `Ignored in-flight record(s) for phase(s) that never started: ${validation.blockedActionIds.filter((id) => neverStarted.has(id)).join(", ")}`,
      )
      validation.blockedActionIds = stillBlocked
    }
  }

  // Stage 6.2 item 2: an interrupted state-changing action is ambiguous. Do not
  // replay it automatically; pause for an operator decision instead.
  if (validation.blockedActionIds.length > 0) {
    releaseOwnership()
    store.updateStatus(engagementId, "PAUSED")
    store.appendAuditLog(
      engagementId,
      "RESUME_PAUSED",
      `Ambiguous in-flight state-changing action(s): ${validation.blockedActionIds.join(", ")}`,
    )
    return `Engagement ${engagementId} paused: action(s) ${validation.blockedActionIds.join(", ")} were in flight when the run stopped and are not safe to replay automatically. Review them before resuming.`
  }

  const plan = checkpoint.plan
  // Replanning may still happen mid-run, but the base plan is never re-derived.
  const planner = options?.plannerOverride ?? new WorkflowPlanner(workflowRegistry, toolRegistry)

  const storedLimitNumber = (name: string): number | undefined => {
    const stored = checkpoint.limits?.[name]
    if (typeof stored === "number" && Number.isFinite(stored) && stored >= 0) return stored
    // Legacy checkpoints only: a run that recorded no numeric limit cannot say
    // what bounded it, so the environment is the last known approval. New
    // checkpoints record the effective numbers and never reach this branch.
    const envName = name === "maxReplans" ? "ARGUS_MAX_REPLANS" : "ARGUS_LLM_MAX_REPLANS"
    const raw = process.env[envName]
    if (!raw) return undefined
    const parsed = Number(raw)
    return Number.isFinite(parsed) && parsed >= 0 ? parsed : undefined
  }

  // Frozen for the whole resume: the limits that bound the plan must not move
  // between the planner call and the checkpoint that records it.
  const effectiveLimits: Record<string, number | string | null> = {
    maxReplans: storedLimitNumber("maxReplans") ?? null,
    llmMaxReplans: storedLimitNumber("llmMaxReplans") ?? null,
    deadlineAt: (checkpoint.limits?.deadlineAt as string | undefined) ?? null,
  }

  // Restore the model and the protected credential references. Secret material
  // itself lives in the encrypted credential store; a missing credential means
  // the authenticated work cannot be resumed truthfully.
  const credStore = new CredentialStore()
  credStore.load()
  const availableRoles = credStore.listRoles()
  const requiredRefs = [
    ...checkpoint.secretRefs,
    ...(checkpoint.authIdentities ?? []).filter((identity) => identity.startsWith("credential:")),
  ]
  const missingRefs = missingCredentialRefs(requiredRefs, availableRoles)
  if (missingRefs.length > 0) {
    releaseOwnership()
    store.updateStatus(engagementId, "PAUSED")
    store.appendAuditLog(engagementId, "RESUME_PAUSED",
      `Required credential reference(s) unavailable: ${missingRefs.join(", ")}`)
    return `Engagement ${engagementId} paused: it needs credential reference(s) ${missingRefs.join(", ")} but none are loaded. Restore them before resuming.`
  }
  if (checkpoint.model) {
    try {
      const service = await import("../planner/llm-service")
      await service.LLMPlannerService.switchModel(checkpoint.model)
    } catch (modelErr) {
      store.appendAuditLog(engagementId, "RESUME_MODEL_WARNING",
        `Could not restore model ${checkpoint.model}: ${(modelErr as Error).message}`)
    }
  }

  store.appendAuditLog(engagementId, "RESUME_RESTORED",
    `Restored checkpoint: ${validation.completedActionIds.length} completed action(s), ` +
    `${validation.retryActionIds.length} read-only retry(ies), usage ` +
    `llm=${checkpoint.budgetUsage.llmCalls} tool=${checkpoint.budgetUsage.toolCalls} ` +
    `cost=${checkpoint.budgetUsage.costUsd}${checkpoint.budgetUsage.costKnown ? "" : " (cost unknown)"}`)
  // Read-only actions interrupted mid-flight are scheduled for a real retry:
  // they are treated as incomplete below even if a stale record says otherwise.
  const retryActionIds = new Set(validation.retryActionIds)
  if (retryActionIds.size > 0) {
    const retryNames = plan.phases
      .filter((phase) => retryActionIds.has(phase.phaseId))
      .map((phase) => phase.name)
    store.appendAuditLog(engagementId, "RESUME_RETRY_READ_ONLY",
      `Scheduling interrupted read-only action(s) for retry: ${retryNames.join(", ") || [...retryActionIds].join(", ")}`)
  }

  // Re-connect bridge. From this instant onward the whole resume lifecycle is
  // under one cleanup contract: one disconnectOnce(), one outer try/finally,
  // and no setup operation outside that guard.
  const bridge =
    options?.bridgeOverride ??
    new WorkersBridge(options?.workersPath ?? join(PROJECT_ROOT, "argus-workers/mcp_server.py"))

  let executionError: Error | null = null
  let persistenceFailed = false
  const persistenceErrors: string[] = []
  let disconnectError: Error | null = null
  let disconnected = false
  let finalizedAfterDisconnect = false
  let setupComplete = false
  let alreadyCompleted = false
  let allFindings: NormalizedFinding[] = []
  let existingFindings: NormalizedFinding[] = []
  let runtimeTaskStore: ITaskStore | null = null
  let allPhaseRecords = new Map<string, PhaseRecord>()
  let startIndex = -1
  let persistResumeCheckpoint: ((completedAt?: string) => void) | null = null
  let degradationEntries: DegradationEntry[] = []
  const degradations: string[] = []
  // Last status computed by the shared finalizer. The no-remaining-phase path
  // reports it, so a run whose saved phases were already terminal cannot be
  // described as resumed while the engagement still says INTERRUPTED.
  let finalStatus: string | null = null

  const restoreLedgerFromCheckpoint = () => {
    const raw = Object.prototype.hasOwnProperty.call(checkpoint as object, "degradationLedger")
      ? (checkpoint as { degradationLedger?: unknown }).degradationLedger
      : undefined
    degradationEntries = restoreDegradationLedger(engagementId, raw)
    for (const entry of degradationEntries) {
      degradations.push(degradationString(entry))
    }
    for (const entry of degradationEntries) {
      if (entry.category !== "degradation-ledger-missing" && entry.category !== "degradation-ledger-corrupt") {
        continue
      }
      try {
        store.appendAuditLog(
          engagementId,
          "DEGRADATION_LEDGER_LIMITATION",
          degradationString(entry),
        )
      } catch {
        // Audit is best-effort; the limitation still reaches the outcome.
      }
    }
  }

  // One persistence-failure recorder for both the mid-run ledger flush and the
  // final teardown: a required durable write that failed is never reported as a
  // durable one (Phase 12.4 / P2).
  const recordPersistenceFailure = (label: string, err: unknown) => {
    persistenceFailed = true
    const detail = `${label}: ${(err as Error).message}`
    persistenceErrors.push(detail)
    emit(`✗ Could not persist ${detail}`)
    try {
      store.appendAuditLog(engagementId, "PERSISTENCE_FAILED", detail)
    } catch {
      // The store itself is unavailable; the result below still reports it.
    }
  }

  const recordDegradation = (
    kind: string,
    detail: string,
    opts?: { phase?: string; source?: string },
  ) => {
    const structured = createDegradationEntry({
      engagementId,
      category: kind,
      reason: detail,
      phase: opts?.phase,
      source: opts?.source,
    })
    const existing = degradationEntries.find((entry) => entry.id === structured.id)
    if (existing) {
      if (isCriticalDegradation(structured) && !isCriticalDegradation(existing)) {
        existing.criticality = "critical"
        existing.affectsFinalConfidence = true
      }
      return
    }
    degradationEntries.push(structured)
    // Persist the durable ledger before anything else in the resume continues.
    // A termination between this entry and the next phase-boundary checkpoint
    // must not lose it. Before the writer exists (setup, tool-health) the entry
    // travels with the first checkpoint; plan-dropped omissions are also
    // re-derived from the checkpoint plan on the next resume.
    if (persistResumeCheckpoint) {
      try {
        persistResumeCheckpoint()
      } catch (err) {
        recordPersistenceFailure("degradation ledger", err)
      }
    }
    const entry = degradationString(structured)
    degradations.push(entry)
    emit(`⚠ Degraded (${structured.category}) — ${structured.reason}`)
    try {
      store.appendAuditLog(engagementId, "RUN_DEGRADED", entry)
    } catch {
      // Reporting is best-effort — it must never stop the resume.
    }
  }

  try {
    // ── Setup phase: every operation below is inside the outer guard ──
    await bridge.connect()

    // The plan came from the static registry. Ask the worker which tools it can
    // actually run, or a resumed phase fails on a missing binary (sqlmap, arjun,
    // sn1per) instead of skipping a tool it never had.
    const workerTools = await (bridge as unknown as { getTools?: () => Promise<unknown[]> }).getTools?.()
    if (workerTools) {
      const blocked = toolRegistry.setWorkerToolStatus(
        workerTools as unknown as import("../workflows/tool-registry").WorkerToolStatus[],
      )
      if (blocked.length > 0) {
        emit(`⚠ ${blocked.length} tool(s) the worker cannot run will be skipped`)
        store.appendAuditLog(
          engagementId,
          "TOOL_AVAILABILITY",
          blocked.map((b) => `${b.name}: ${b.reason}`).join("; "),
        )
        for (const blockedTool of blocked) {
          recordDegradation(
            "tool-unavailable",
            `${blockedTool.name}: ${blockedTool.reason}`,
            { source: "tool-health" },
          )
        }
      }
    }

    const confidenceEngine = new ConfidenceEngine()
    const executor =
      options?.executorOverride ??
      new InProcessExecutor(
        toolRegistry,
        bridge as WorkersBridge,
        confidenceEngine,
        workflowRegistry,
      )
    executor.loadGates(plan.workflow)
    executor.setOnProgress((event) => { emit(event) })

    credStore.clear()

    // Load existing phases and findings
    existingFindings = store.getFindings(engagementId)
    allFindings = [...existingFindings]
    const existingPhases = store.getPhases(engagementId)
    // A retried action is incomplete by definition, even if the stored record
    // still looks completed, so exclude its phase name from the skip set.
    const retryPhaseNames = new Set(
      plan.phases.filter((p) => retryActionIds.has(p.phaseId)).map((p) => p.name),
    )
    const completedPhaseNames = new Set(
      existingPhases
        .filter(
          (p) =>
            (p.status === "COMPLETED" || p.status === "PARTIAL") &&
            !retryPhaseNames.has(p.name),
        )
        .map((p) => p.name),
    )

    // Find the first incomplete phase; retried phases were excluded above.
    startIndex = plan.phases.findIndex(
      (p) => !completedPhaseNames.has(p.name),
    )

    // Build phase records for every approved phase. Both paths need them: an
    // ordinary resume executes from them, and a run with nothing left to do
    // must feed the persisted terminal records to the completion gate instead
    // of reporting an empty phase list (Phase 12.4).
    // Match by ID first (exact phase identity), then by name (workflow may have
    // shifted indices). Without name fallback, a reordered workflow would assign
    // PENDING status to all phases, causing the inner loop to re-execute
    // already-completed work.
    for (const p of plan.phases) {
      let record: PhaseRecord | undefined

      // Exact ID match — same phase from the same workflow position
      const byId = existingPhases.find((ep) => ep.id === p.phaseId)
      if (byId) {
        record = byId
      } else {
        // Name fallback — same phase name but possibly shifted index.
        // Only reuse completed/partial status; a PENDING stored phase at a
        // different index is a genuinely new variant of that phase.
        const byName = existingPhases.find(
          (ep) => ep.name === p.name && (ep.status === "COMPLETED" || ep.status === "PARTIAL"),
        )
        record = byName ?? {
          id: p.phaseId,
          engagementId,
          name: p.name,
          status: "PENDING",
          capabilities: p.requiredCapabilities,
          executionMode: p.toolExecution ?? "sequential",
          replanCycle: p.replanCycle ?? false,
        }
      }

      allPhaseRecords.set(p.phaseId, record)
    }

    // ── Runtime orchestration: recover the persistent task queue ──
    // Existing tasks keep their completed status; a task left RUNNING by a
    // terminated process is reconciled before any phase can execute again.
    runtimeTaskStore = asTaskStore(store)
    const phaseTasks = new Map<string, AssessmentTask>()
    if (runtimeTaskStore) {
      try {
        reconcileInterruptedTasks(runtimeTaskStore, engagementId)
        for (const [pid, task] of ensurePhaseTasks(runtimeTaskStore, { engagementId, plan })) {
          phaseTasks.set(pid, task)
        }
        syncPhaseTaskPriorities(runtimeTaskStore, engagementId, plan)
        // Bring newly created task rows in line with persisted phase history so
        // already-completed phases never block the scheduler on resume.
        for (const [pid, task] of phaseTasks) {
          const record = allPhaseRecords.get(pid)
          if (!record) continue
          const target =
            record.status === "COMPLETED"
              ? "COMPLETED"
              : record.status === "SKIPPED"
                ? "SKIPPED"
                : record.status === "FAILED" || record.status === "PARTIAL"
                  ? "FAILED"
                  : undefined
          if (target && task.status !== target) {
            const reconciledTask = forceTaskStatus(
              runtimeTaskStore,
              engagementId,
              task.taskId,
              target,
              "reconciled from persisted phase history",
            )
            if (reconciledTask) phaseTasks.set(pid, reconciledTask)
          }
        }
        const admittedBefore = admitDynamicTasks(runtimeTaskStore, {
          engagementId,
          plan,
          phaseRecords: allPhaseRecords,
          phaseTasks,
          configurePhase: (dynamicPhase) => {
            dynamicPhase.config.engagementId = engagementId
            dynamicPhase.config.continuityId = dynamicPhase.config.continuityId ?? `RUN-${engagementId}`.slice(0, 128)
            dynamicPhase.target = dynamicPhase.target || engagement.target
          },
        })
        if (admittedBefore.length > 0) {
          store.savePhases(engagementId, Array.from(allPhaseRecords.values()))
          if (startIndex === -1) {
            startIndex = plan.phases.findIndex((p) => p.phaseId === admittedBefore[0].phaseId)
          }
        }
      } catch (taskErr) {
        emit(`✗ Task queue recovery failed: ${(taskErr as Error).message}`)
        recordPersistenceFailure("task queue recovery", taskErr)
        throw taskErr
      }
    }

    // Restore the durable degradation history before any new event is added.
    // A resume with no remaining phase must report the same critical fallbacks
    // and optional omissions an ordinary resume would restore.
    restoreLedgerFromCheckpoint()

    // One checkpoint writer for every resume: the post-replan one and the final
    // one. Writing from a single function keeps the inserted phases, both
    // counters, the limits and the degradation ledger identical, whether or not
    // a phase still had to execute.
    const writeResumeCheckpoint = (
      replanUsage: { rule: number; llm: number },
      completedAt?: string,
    ): void => {
      const checkpointStore = store as IEngagementStore & {
        saveCheckpoint?: (checkpoint: ReturnType<typeof buildCheckpoint>) => void
      }
      if (typeof checkpointStore.saveCheckpoint !== "function") return
      checkpointStore.saveCheckpoint(buildCheckpoint({
        engagement: store.getEngagement(engagementId)!,
        plan,
        phases: Array.from(allPhaseRecords.values()),
        scope: checkpoint.scope,
        model: checkpoint.model,
        limits: effectiveLimits,
        replanUsage,
        secretRefs: checkpoint.secretRefs,
        proofStatus: checkpoint.proofStatus,
        degradationLedger: degradationEntries,
        budgetUsage: {
          ...checkpoint.budgetUsage,
          toolCalls: Math.max(checkpoint.budgetUsage.toolCalls, allPhaseRecords.size),
        },
        startedAt: checkpoint.startedAt,
        ...(completedAt ? { completedAt } : {}),
      }))
    }

    // Coverage the planner already dropped when the plan was approved travels
    // with the checkpoint. Surface it on every resume — a completed run whose
    // plan omitted a capability keeps that limitation. Restored entries with the
    // same identity are deduplicated by the ledger.
    const recordPlanDegradations = (): void => {
      if (!plan.degradations || plan.degradations.length === 0) return
      for (const dropped of plan.degradations) {
        try {
          store.appendAuditLog(engagementId, "PHASE_SKIPPED", dropped)
        } catch {
          // Audit logging is best-effort.
        }
        recordDegradation("capability-missing", dropped)
      }
    }

    if (startIndex === -1) {
      alreadyCompleted = true
      // The engagement can be INTERRUPTED while every phase is already
      // terminal: the process may have crashed after recording the last phase
      // and before persisting the final status. Finalise it through the same
      // contract as an ordinary resume instead of reporting "already
      // completed" over an INTERRUPTED row.
      store.appendAuditLog(engagementId, "RESUME_FINALIZE",
        `No phase remains to execute; finalising ${allPhaseRecords.size} saved phase record(s)`)
      const storedUsage = checkpoint.replanUsage
      persistResumeCheckpoint = (completedAt?: string): void =>
        writeResumeCheckpoint(
          storedUsage && Number.isInteger(storedUsage.rule) && Number.isInteger(storedUsage.llm)
            ? { rule: storedUsage.rule, llm: storedUsage.llm }
            : { rule: 0, llm: 0 },
          completedAt,
        )
      recordPlanDegradations()
      setupComplete = true
    } else {
      store.appendAuditLog(engagementId, "RESUME_START",
        `Resuming engagement from phase ${startIndex} (${plan.phases[startIndex].phaseId})`)

      // Update engagement status back to RUNNING
      store.updateStatus(engagementId, "RUNNING")

      // Ensure phases are saved
      store.savePhases(engagementId, Array.from(allPhaseRecords.values()))

      // Reconstruct PlannerContext from stored phases
      const targetType = detectTargetType(engagement.target)
      const authState = detectAuthState(engagement.target)
      const executedCapabilities = new Set<Capability>()
      const insertedPhaseIds = new Set<string>()

      for (const ep of existingPhases) {
        if (ep.status === "COMPLETED" || ep.status === "PARTIAL") {
          for (const cap of ep.capabilities) {
            executedCapabilities.add(cap as Capability)
          }
        }
        insertedPhaseIds.add(ep.id)
      }

      // Replan budgets are engagement-lifetime, not process-lifetime. The
      // checkpoint records the cycles already consumed, because a phase count says
      // nothing at all about the independent LLM counter: restoring it as 0 gave
      // every restart a fresh LLM budget, so a resumed run inserted phases the
      // approved limits never allowed. A checkpoint written before the snapshot
      // existed keeps the conservative count below.
      const storedReplanUsage = checkpoint.replanUsage
      // The audit log records one REPLAN_INSERT per planner invocation; if it
      // records more cycles than the approved plan can attribute, the plan itself
      // is stale (a checkpoint from before inserted phases were persisted). The
      // shortfall cannot be charged to either budget alone, so it is charged to
      // both: that errs toward refusing a replan, never toward spending the same
      // allowance twice.
      const auditReplanCycles = store
        .getAuditLog(engagementId)
        .filter((entry) => entry.eventType === "REPLAN_INSERT").length
      // A replan cycle is one planner invocation, not one phase:`replan()` can
      // insert several phases while incrementing a source's counter only once.
      // Counting replan phases therefore overcharged the allowance — one call that
      // inserted three phases restored the counter as three and exhausted a budget
      // the approved limit still allowed. Cycles are counted by the invocation id
      // the planner stamps on every inserted phase, and a source is charged at most
      // once per invocation; an invocation that produced both rule-driven and
      // LLM-driven phases charged both, so both are restored.
      const replanAttribution = (() => {
        const byCycle = new Map<string, { rule: boolean; llm: boolean }>()
        let legacyPhases = 0
        for (const phase of plan.phases) {
          if (!phase.replanCycle) continue
          const replan = (phase.config as { replan?: { source?: string; cycleId?: string } } | undefined)?.replan
          const cycleId = typeof replan?.cycleId === "string" && replan.cycleId.length > 0 ? replan.cycleId : undefined
          const isLlm = replan?.source === "replan-llm"
          if (!cycleId) {
            // Written by a planner that recorded no invocation identity. One phase
            // is the only evidence of one cycle, and which source spent it is
            // unknowable, so it is counted as its own unattributed cycle.
            legacyPhases++
            continue
          }
          const entry = byCycle.get(cycleId) ?? { rule: false, llm: false }
          if (isLlm) entry.llm = true
          else entry.rule = true
          byCycle.set(cycleId, entry)
        }
        // A stored replan phase the plan no longer holds is evidence of a cycle too
        // (the checkpoint saw the phase before the plan did). It gets the same
        // conservative treatment as any other unattributable cycle.
        const planPhaseIds = new Set(plan.phases.map((phase) => phase.phaseId))
        for (const ep of existingPhases) {
          if (ep.replanCycle && !planPhaseIds.has(ep.id)) legacyPhases++
        }
        let rule = 0
        let llm = 0
        for (const entry of byCycle.values()) {
          if (entry.rule) rule++
          if (entry.llm) llm++
        }
        return { rule, llm, attributedCycles: byCycle.size, legacyPhases }
      })()
      const planReplanUsage = { rule: replanAttribution.rule, llm: replanAttribution.llm }
      const unattributedCycles = Math.max(
        replanAttribution.legacyPhases,
        Math.max(0, auditReplanCycles - replanAttribution.attributedCycles),
      )
      let replanCount = 0
      let llmReplanCount = 0
      if (storedReplanUsage) {
        replanCount = Math.max(storedReplanUsage.rule, planReplanUsage.rule + unattributedCycles)
        llmReplanCount = Math.max(storedReplanUsage.llm, planReplanUsage.llm + unattributedCycles)
        store.appendAuditLog(
          engagementId,
          "RESUME_REPLAN_BUDGET",
          `Restored replan usage from checkpoint: rule=${replanCount}/${effectiveLimits.maxReplans ?? "default"} ` +
            `llm=${llmReplanCount}/${effectiveLimits.llmMaxReplans ?? "default"}` +
            (unattributedCycles > 0
              ? ` (${unattributedCycles} cycle(s) could not be attributed to a recorded invocation — the plan is stale or predates cycle identity; charged to both budgets)`
              : ""),
        )
      } else {
        // Checkpoints written before replanUsage existed carry no LLM counter. The
        // audit log still records one REPLAN_INSERT per cycle that inserted phases,
        // so such a run cannot silently regain its whole allowance on the next
        // restart. Every cycle is counted, rule-driven ones included: that errs
        // toward suppressing a replan, never toward exceeding the approved limit.
        replanCount = planReplanUsage.rule + replanAttribution.legacyPhases
        llmReplanCount = Math.max(planReplanUsage.llm + replanAttribution.legacyPhases, auditReplanCycles)
        if (llmReplanCount > 0) {
          store.appendAuditLog(
            engagementId,
            "RESUME_REPLAN_BUDGET",
            `No replan usage snapshot in the checkpoint; reconstructed ${llmReplanCount} prior replan cycle(s) from the audit log`,
          )
        }
      }

      // Every later checkpoint this resume persists reads the live counters.
      persistResumeCheckpoint = (completedAt?: string): void =>
        writeResumeCheckpoint({ rule: replanCount, llm: llmReplanCount }, completedAt)

      // Same reporting contract as `runAssessment`: a resumed run that lost coverage
      // says so instead of reading as clean. Without this, `argus resume` printed a
      // report for a run whose phases were skipped or failed with no mention of it.
      recordPlanDegradations()

      setupComplete = true

      // Execute phases with replan support
      let i = startIndex
      while (i < plan.phases.length) {
        if (engagementLease) engagementLease.assertOwned()
        if (runtimeTaskStore) {
          try {
            const admitted = admitDynamicTasks(runtimeTaskStore, {
              engagementId,
              plan,
              phaseRecords: allPhaseRecords,
              phaseTasks,
              configurePhase: (dynamicPhase) => {
                dynamicPhase.config.engagementId = engagementId
                dynamicPhase.config.continuityId = dynamicPhase.config.continuityId ?? `RUN-${engagementId}`.slice(0, 128)
                dynamicPhase.target = dynamicPhase.target || engagement.target
              },
            })
            if (admitted.length > 0) {
              store.savePhases(engagementId, Array.from(allPhaseRecords.values()))
              emit(`⠋ Admitted ${admitted.length} dynamic task(s) into the resumed plan`)
            }
          } catch (admitErr) {
            emit(`⚠ Dynamic task admission failed on resume: ${(admitErr as Error).message}`)
          }
        }
        const phase = plan.phases[i]

        // Check if phase was already completed; an interrupted read-only action
        // is deliberately not skipped.
        const phaseRecord = allPhaseRecords.get(phase.phaseId)!
        const retrying = retryActionIds.has(phase.phaseId)
        if (
          (phaseRecord.status === "COMPLETED" || phaseRecord.status === "PARTIAL") &&
          !retrying
        ) {
          i++
          continue
        }

        if (retrying) {
          phaseRecord.completedAt = undefined
          phaseRecord.error = undefined
          store.appendAuditLog(engagementId, "PHASE_RETRY_READ_ONLY",
            `Retrying interrupted read-only phase ${phase.name} (${phase.phaseId})`)
        }

        emit({ type: "phase_start", phaseId: phase.phaseId, name: phase.name, total: plan.phases.length, phaseIndex: i })
        // Stage 3: the worker only recovers a durable session when it is told which
        // logical execution this is. The id comes from the phase record (written
        // before the original run started); the derived fallback matches the one
        // workflow-runner uses, so a phase recorded before this column existed
        // still resumes the same execution instead of opening a new one.
        const continuityId =
          phaseRecord.continuityId ??
          (phase.config?.continuityId as string | undefined) ??
          `RUN-${engagementId}`.slice(0, 128)
        phase.config = {
          ...(phase.config ?? {}),
          engagementId,
          continuityId,
        }
        phaseRecord.continuityId = continuityId
        // A resumed retry may restart a completed read-only, failed or skipped
        // phase. Record that as an explicit re-execution decision; every other
        // transition stays on the normal validated lifecycle path.
        const previousStatus = phaseRecord.status
        const reexecutes =
          previousStatus === "COMPLETED" ||
          previousStatus === "PARTIAL" ||
          previousStatus === "FAILED" ||
          previousStatus === "SKIPPED"

        // Recover this phase's task, enforce scheduler eligibility, and record
        // the execution attempt in the ledger before the executor runs.
        let activeTask: AssessmentTask | undefined
        let activeExecutionId: string | undefined
        if (runtimeTaskStore) {
          try {
            activeTask = runtimeTaskStore.listTasks(engagementId).find((task) => task.phaseId === phase.phaseId)
            if (activeTask) {
              if (activeTask.status === "COMPLETED" && !retrying) {
                phaseTasks.set(phase.phaseId, activeTask)
                i++
                continue
              }
              if (
                activeTask.status === "FAILED" ||
                activeTask.status === "SKIPPED" ||
                activeTask.status === "CANCELLED" ||
                (activeTask.status === "COMPLETED" && retrying)
              ) {
                activeTask = queueTaskForExecution(
                  runtimeTaskStore,
                  activeTask,
                  retrying ? "resume retry re-queues a previously completed task" : "resume re-queues an incomplete task",
                )
                phaseTasks.set(phase.phaseId, activeTask)
              }
              const resumeTasks = runtimeTaskStore.listTasks(engagementId)
              const resumeConstraints: ScheduleConstraints = {
                concurrencyLimit: 1,
                maxTasksPerCycle: 1,
                budgetRemaining: Math.max(1, plan.phases.length - i),
                starvationAfterMs: 5 * 60 * 1000,
              }
              const schedule = selectSchedulableTasks(resumeTasks, resumeConstraints)
              if (!schedule.eligible.some((task) => task.taskId === activeTask!.taskId)) {
                const reason =
                  schedule.blocked.find((entry) => entry.taskId === activeTask!.taskId)?.reason ??
                  schedule.stoppedReason ??
                  "task is not eligible"
                store.appendAuditLog(engagementId, "TASK_NOT_ELIGIBLE", `${phase.name}: ${reason}`)
                emit(`⚠ Task for phase ${phase.name} not eligible: ${reason}`)
                const blocked = forceTaskStatus(runtimeTaskStore, engagementId, activeTask.taskId, "BLOCKED", reason)
                if (blocked) phaseTasks.set(phase.phaseId, blocked)
                phaseRecord.status = "FAILED"
                phaseRecord.completedAt = new Date().toISOString()
                phaseRecord.error = `not scheduled: ${reason}`
                store.savePhase(engagementId, phaseRecord, reexecutes ? { allowReexecution: true, reason } : undefined)
                recordDegradation("phase-failed", `${phase.name} not scheduled: ${reason}`, { phase: phase.name })
                i++
                continue
              }
              const sideEffecting = !phase.replanCycle && !["web_recon", "recon", "replan-manual", "vuln_scan", "auth_detection"].includes(phase.name)
              // An explicit retry of completed work gets a stable generation
              // identity tied to the checkpoint that requested it. Replaying
              // the same request deduplicates; a new request can execute.
              const retryGeneration = checkpoint.createdAt ?? checkpoint.checkpointAt ?? "retry"
              const begin = beginTaskExecution(runtimeTaskStore, activeTask, {
                idempotencyKey: retrying ? `phase:${phase.phaseId}:retry:${retryGeneration}` : `phase:${phase.phaseId}`,
                workerIdentity: "resume",
                sideEffecting,
              })
              if (!begin.started) {
                if (begin.action === "duplicate") {
                  // A completed ledger attempt is not proof that THIS phase
                  // completed. A FAILED/PARTIAL/SKIPPED phase record keeps its
                  // status: marking it COMPLETED here reported work that never
                  // ran (F-04).
                  if (phaseRecord.status === "FAILED" || phaseRecord.status === "PARTIAL" || phaseRecord.status === "SKIPPED") {
                    const reason = `execution ledger already holds a completed attempt for ${phase.name}, but the phase is ${phaseRecord.status}; refusing to mark it COMPLETED without execution`
                    const blocked = forceTaskStatus(runtimeTaskStore, engagementId, activeTask.taskId, "BLOCKED", reason)
                    if (blocked) phaseTasks.set(phase.phaseId, blocked)
                    phaseRecord.completedAt = new Date().toISOString()
                    phaseRecord.error = reason
                    store.savePhase(engagementId, phaseRecord, reexecutes ? { allowReexecution: true, reason } : undefined)
                    recordDegradation("phase-failed", `${phase.name}: ${reason}`, { phase: phase.name })
                    emit(`⚠ ${reason}`)
                    i++
                    continue
                  }
                  phaseRecord.status = "COMPLETED"
                  phaseRecord.completedAt = phaseRecord.completedAt ?? new Date().toISOString()
                  store.savePhase(engagementId, phaseRecord, reexecutes ? { allowReexecution: true, reason: "execution already completed" } : undefined)
                  phaseTasks.set(phase.phaseId, activeTask)
                  i++
                  continue
                }
                const reason = begin.reason
                emit(`⚠ Task for phase ${phase.name} blocked by the execution ledger: ${reason}`)
                const blocked = forceTaskStatus(runtimeTaskStore, engagementId, activeTask.taskId, "BLOCKED", reason)
                if (blocked) phaseTasks.set(phase.phaseId, blocked)
                phaseRecord.status = "FAILED"
                phaseRecord.completedAt = new Date().toISOString()
                phaseRecord.error = `execution blocked: ${reason}`
                store.savePhase(engagementId, phaseRecord, reexecutes ? { allowReexecution: true, reason } : undefined)
                recordDegradation("phase-failed", `${phase.name} blocked: ${reason}`, { phase: phase.name })
                i++
                continue
              }
              activeTask = begin.nextTask
              phaseTasks.set(phase.phaseId, activeTask)
              activeExecutionId = begin.record.executionId
            }
          } catch (taskErr) {
            recordPersistenceFailure("task ledger", taskErr)
            throw taskErr
          }
        }

        phaseRecord.status = "RUNNING"
        phaseRecord.startedAt = new Date().toISOString()
        store.savePhase(
          engagementId,
          phaseRecord,
          reexecutes
            ? { allowReexecution: true, reason: `resume retry of ${phaseRecord.name} (previous status ${previousStatus})` }
            : undefined,
        )

        let result: Awaited<ReturnType<typeof executor.execute>>
        try {
          result = await executor.execute(phase)
        } catch (execErr) {
          if (runtimeTaskStore && activeTask && activeExecutionId) {
            try {
              const message = (execErr as Error).message
              const sideEffecting = !phase.replanCycle && !["web_recon", "recon", "replan-manual", "vuln_scan", "auth_detection"].includes(phase.name)
              const failureClass = classifyFailure({ message, sideEffecting })
              const recovery = decideRecovery(failureClass, { attemptCount: activeTask.attemptCount, maxAttempts: 1, sideEffecting })
              completeTaskExecution(runtimeTaskStore, engagementId, activeExecutionId, {
                status: recovery.decision === "reconcile" ? "UNKNOWN_OUTCOME" : "FAILED",
                failureClass,
                failureDetail: message,
                recoveryDecision: recovery.decision,
              })
              const targetTaskStatus = recovery.decision === "reconcile" || recovery.decision === "block" ? "BLOCKED" : "FAILED"
              const failedTask = forceTaskStatus(runtimeTaskStore, engagementId, activeTask.taskId, targetTaskStatus, message)
              if (failedTask) phaseTasks.set(phase.phaseId, failedTask)
            } catch (ledgerErr) {
              recordPersistenceFailure("failed execution attempt", ledgerErr)
            }
          }
          throw execErr
        }

        for (const finding of result.findings) {
          const promoted = confidenceEngine.promote(finding)
          finding.confidence = promoted
          // Same identity as the run path: a resumed phase that re-observes
          // something already stored must not report it twice.
          mergeFinding(allFindings, finding)
        }

        phaseRecord.status = result.status === "failed" ? "FAILED" : result.status === "partial" ? "PARTIAL" : result.status === "skipped" ? "SKIPPED" : "COMPLETED"

        // Evidence-aware runtime completion on resume: the same completion
        // contract rules as a fresh run decide whether the task may complete.
        if (runtimeTaskStore && activeTask && activeExecutionId) {
          try {
            const evidenceRecords = taskEvidenceFromFindings(
              engagementId,
              activeTask.taskId,
              activeExecutionId,
              result.findings,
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
              if (phaseRecord.status === "COMPLETED" || phaseRecord.status === "PARTIAL") phaseRecord.status = "PARTIAL"
              result.errors.push(reason)
              try {
                store.appendAuditLog(engagementId, "TASK_COMPLETION_BLOCKED", `${phase.name}: ${reason}`)
              } catch { /* audit is best-effort */ }
              recordDegradation("phase-partial", `${phase.name}: ${reason}`, { phase: phase.name })
              completeTaskExecution(runtimeTaskStore, engagementId, activeExecutionId, {
                status: "FAILED",
                failureClass: "verification_failure",
                failureDetail: reason,
                recoveryDecision: "fail",
                evidenceReferences: mergedEvidence,
              })
              const failedTask = forceTaskStatus(runtimeTaskStore, engagementId, activeTask.taskId, "FAILED", reason)
              if (failedTask) phaseTasks.set(phase.phaseId, failedTask)
            } else {
              activeTask = runtimeTaskStore.saveTask({
                ...activeTask,
                evidenceReferences: mergedEvidence,
                updatedAt: new Date().toISOString(),
              })
              // The ledger records the outcome the phase actually reached, not
              // an optimistic COMPLETED for a failed or partial phase (F-04).
              completeTaskExecution(runtimeTaskStore, engagementId, activeExecutionId, {
                status: phaseRecord.status === "COMPLETED" ? "COMPLETED" : phaseRecord.status === "SKIPPED" ? "SKIPPED" : "FAILED",
                ...(phaseRecord.status === "PARTIAL" || phaseRecord.status === "FAILED"
                  ? { failureDetail: `phase ended ${phaseRecord.status}` }
                  : {}),
                resultReference: phase.phaseId,
                evidenceReferences: mergedEvidence,
              })
              const targetStatus = phaseRecord.status === "COMPLETED" ? "COMPLETED" : phaseRecord.status === "SKIPPED" ? "SKIPPED" : "FAILED"
              const updatedTask = forceTaskStatus(
                runtimeTaskStore,
                engagementId,
                activeTask.taskId,
                targetStatus,
                phaseRecord.status === "COMPLETED" ? "phase completed" : `phase ended ${phaseRecord.status}`,
              )
              if (updatedTask) phaseTasks.set(phase.phaseId, updatedTask)
            }
          } catch (ledgerErr) {
            recordPersistenceFailure("task ledger", ledgerErr)
          }
        }

        phaseRecord.completedAt = new Date().toISOString()
        if (result.errors.length > 0) phaseRecord.error = result.errors.join("; ")
        store.savePhase(engagementId, phaseRecord)
        // A resumed run can be restarted again: persist as we go so the second
        // restart resumes with this phase's findings instead of losing them.
        store.saveFindings(engagementId, allFindings)
        store.appendAuditLog(engagementId, "PHASE_COMPLETE",
          `Phase ${phaseRecord.name}: ${phaseRecord.status}`)

        // A phase that did not complete cleanly is degraded coverage, exactly as
        // the fresh path records it (the runner's pre-flight skip and its
        // retry-then-skip fall back to these same kinds).
        if (phaseRecord.status === "FAILED") {
          recordDegradation(
            "phase-failed",
            `${phase.name} failed and was skipped: ${result.errors.join("; ") || "no error detail"}`,
            { phase: phase.name },
          )
          emit({ type: "phase_error", phaseId: phase.phaseId, name: phase.name, error: result.errors.join("; ") })
        } else if (phaseRecord.status === "PARTIAL") {
          recordDegradation(
            "phase-partial",
            `${phase.name} finished partially${result.errors.length > 0 ? `: ${result.errors.join("; ")}` : ""}`,
            { phase: phase.name },
          )
          emit({ type: "phase_complete", phaseId: phase.phaseId, name: phase.name, findings: result.findings.length, status: phaseRecord.status })
        } else if (phaseRecord.status === "SKIPPED") {
          recordDegradation(
            "phase-skipped",
            `${phase.name} was skipped${result.errors.length > 0 ? `: ${result.errors.join("; ")}` : ""}`,
            { phase: phase.name },
          )
          emit({ type: "phase_complete", phaseId: phase.phaseId, name: phase.name, findings: result.findings.length, status: phaseRecord.status })
        } else {
          emit({ type: "phase_complete", phaseId: phase.phaseId, name: phase.name, findings: result.findings.length, status: phaseRecord.status })
        }

        // Persist the durable ledger at every phase boundary so a second crash
        // keeps this phase's degradation and findings.
        persistResumeCheckpoint()

        for (const cap of phase.requiredCapabilities) {
          executedCapabilities.add(cap)
        }
        insertedPhaseIds.add(phase.phaseId)

        if (!phase.replanCycle) {
          const replanCtx: PlannerContext = {
            target: engagement.target,
            targetType,
            authState,
            findings: allFindings,
            executedCapabilities,
            insertedPhases: insertedPhaseIds,
            replanCount,
            // Stage 6.2 item 2: restore the limits approved with the plan, not
            // whatever the environment happens to say after the restart.
            maxReplans: typeof effectiveLimits.maxReplans === "number" ? effectiveLimits.maxReplans : undefined,
            llmMaxReplans: typeof effectiveLimits.llmMaxReplans === "number" ? effectiveLimits.llmMaxReplans : undefined,
            llmReplanCount,
          }
          const replanPhases = await planner.replan(replanCtx)
          replanCount = replanCtx.replanCount
          llmReplanCount = replanCtx.llmReplanCount ?? llmReplanCount

          if (replanPhases && replanPhases.length > 0) {
            emit({ type: "phase_replan", count: replanPhases.length })
            store.appendAuditLog(engagementId, "REPLAN_INSERT",
              `Inserting ${replanPhases.length} replan phase(s) at position ${i + 1}`)

            let insertOffset = 0
            for (const rp of replanPhases) {
              for (const cap of rp.requiredCapabilities) {
                executedCapabilities.add(cap)
              }
              plan.phases.splice(i + 1 + insertOffset, 0, rp)
              insertOffset++
              plan.errorRecovery[rp.phaseId] = "retry_once_then_skip"
              allPhaseRecords.set(rp.phaseId, {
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
            store.savePhases(engagementId, Array.from(allPhaseRecords.values()))

            // Same contract as the fresh run: the inserted phases, the
            // cycles they consumed and the degradation ledger must be durable
            // before the next phase runs, or a hard termination forgets them.
            persistResumeCheckpoint()
            store.appendAuditLog(engagementId, "REPLAN_CHECKPOINT",
              `Persisted ${replanPhases.length} inserted phase(s) with usage rule=${replanCount} llm=${llmReplanCount} before executing them`)
          }
        }

        i++
      }
    }
  } catch (error) {
    executionError = error as Error
    emit(`✗ Resume error: ${executionError.message}`)
    // The store may be the thing that failed. Recording the error is
    // best-effort; it must not replace the original failure or skip teardown.
    try {
      store.appendAuditLog(engagementId, "RESUME_ERROR",
        `Resume error: ${executionError.message}`)
    } catch {
      // Store unavailable — the result below still reports the error.
    }
  } finally {
    const persist = (label: string, write: () => void) => {
      try {
        write()
      } catch (err) {
        recordPersistenceFailure(label, err)
      }
    }
    const disconnectOnce = async () => {
      if (disconnected) return
      disconnected = true
      try {
        await bridge.disconnect()
      } catch (err) {
        disconnectError = err as Error
        emit(`✗ Worker disconnect failed: ${disconnectError.message}`)
      }
    }

    // One finalizer for both paths. A resume with no phase left to execute is
    // still a resume: its saved phases and restored degradation ledger must go
    // through the same completion gate and the same persistence contract as an
    // ordinary resume (Phase 12.4 / DEF-019).
    {
      const computeOutcome = () => {
        const ledger = goalLedgerForFindings(allFindings, {
          id: `goal-${engagementId}`,
          objective: `substantiate assessment of ${engagement.target}`,
        })
        const accounting = verificationAccounting(allFindings)
        const base = decideRunOutcome({
          executionError: executionError !== null,
          persistenceError: persistenceFailed,
          phaseStatuses: Array.from(allPhaseRecords.values()).map((p) => ({ name: p.name, status: p.status })),
          degradations,
          degradationLedger: degradationEntries,
          findings: allFindings,
          verification: accounting,
          findingGoalsCreated: ledger.findingGoalsCreated,
          findingGoalsProven: ledger.findingGoalsProven,
          assessmentGoal: ledger.assessmentGoal.state,
        })
        if (!runtimeTaskStore) return base
        try {
          const taskSummary = summarizeTaskOutcomes(runtimeTaskStore.listTasks(engagementId))
          if (taskSummary.gaps.length === 0) return base
          const gaps = [...base.gaps, ...taskSummary.gaps]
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
        if (disconnectError && executionError !== disconnectError) {
          reasons.push(`worker disconnect failed — ${disconnectError.message}`)
        }
        if (persistenceFailed) reasons.push(`persistence failed — ${persistenceErrors.join("; ")}`)
        return `FAILED: ${reasons.join("; ") || "execution error"}`
      }

      try {
        // 1. Durable evidence before teardown. A setup failure that never
        // established the phase record must not overwrite the saved checkpoint.
        if (setupComplete && persistResumeCheckpoint) {
          persist("final checkpoint", () => persistResumeCheckpoint!(new Date().toISOString()))
          persist("findings", () => store.saveFindings(engagementId, allFindings))
        }

        // 2. Disconnect before computing and persisting the final outcome.
        await disconnectOnce()
        if (disconnectError && !executionError) executionError = disconnectError

        // 3. Same authoritative goal ledger as the fresh runner. Both derive
        // goal counts from persisted facts, never from optimistic counters.
        let outcome = computeOutcome()
        persist("final status", () => store.updateStatus(engagementId, outcome.status))
        if (!persistenceFailed) {
          persist("outcome audit", () => store.appendAuditLog(
            engagementId,
            "RUN_OUTCOME",
            auditDetail(outcome),
          ))
        }
        if (!persistenceFailed) {
          persist("completion audit", () => store.appendAuditLog(engagementId, "RESUME_COMPLETE",
            executionError
              ? `Resume failed: ${executionError.message}`
              : `Resume completed — ${allFindings.length - existingFindings.length} new finding(s)`))
        }

        // 4. A late failure invalidates the computed status: recompute as FAILED
        // and persist it when the store is still available.
        finalStatus = outcome.status
        if (persistenceFailed) {
          outcome = computeOutcome()
          finalStatus = outcome.status
          persist("failed status", () => store.updateStatus(engagementId, outcome.status))
          persist("failure audit", () => store.appendAuditLog(
            engagementId,
            "RUN_OUTCOME",
            auditDetail(outcome),
          ))
          try {
            store.appendAuditLog(
              engagementId,
              "RESUME_COMPLETE",
              `Resume failed: required persistence failed — ${persistenceErrors.join("; ")}`,
            )
          } catch {
            // Store unavailable — the returned message still reports the failure.
          }
        }
        finalizedAfterDisconnect = true
        emit({ type: "scan_complete", totalFindings: allFindings.length })
        for (const line of degradationSummaryLines(
          degradations,
          executionError || persistenceFailed ? "Resume failed" : "Resume completed",
        )) {
          emit(line)
        }
      } catch (teardownErr) {
        const err = teardownErr as Error
        emit(`✗ Resume teardown failed: ${err.message}`)
        if (!executionError) executionError = err
        finalStatus = "FAILED"
        try {
          store.updateStatus(engagementId, "FAILED")
          store.appendAuditLog(engagementId, "RUN_OUTCOME", `FAILED: teardown error — ${err.message}`)
        } catch {
          // Store unavailable — the returned message still reports the failure.
        }
      } finally {
        await disconnectOnce()
        const readDisconnectFailure = (): Error | null => disconnectError
        const lateDisconnect = readDisconnectFailure()
        if (lateDisconnect && !finalizedAfterDisconnect) {
          if (!executionError) executionError = lateDisconnect
          finalStatus = "FAILED"
          try {
            store.updateStatus(engagementId, "FAILED")
            store.appendAuditLog(
              engagementId,
              "RUN_OUTCOME",
              `FAILED: worker disconnect failed — ${lateDisconnect.message}`,
            )
            store.appendAuditLog(engagementId, "RESUME_COMPLETE", `Resume failed: ${lateDisconnect.message}`)
          } catch {
            // Store unavailable — the returned message still reports the failure.
          }
        }
        // Always release execution ownership, whether the resume succeeded,
        // failed or threw.
        releaseOwnership()
      }
    }
  }

  const finalExecutionError = executionError as Error | null
  const finalDisconnectError = disconnectError as Error | null

  if (alreadyCompleted) {
    if (finalExecutionError || persistenceFailed || finalDisconnectError) {
      const parts: string[] = []
      if (finalExecutionError) parts.push(finalExecutionError.message)
      if (finalDisconnectError && finalExecutionError !== finalDisconnectError) {
        parts.push(`worker disconnect failed: ${finalDisconnectError.message}`)
      }
      if (persistenceFailed) {
        parts.push(`required persistence failed — ${persistenceErrors.join("; ")}`)
      }
      return `Resume failed: ${parts.join("; ") || "unknown error"}`
    }
    // The persisted status is the authority; say which one was recorded
    // instead of implying a completion the run never persisted.
    return `All phases already completed for engagement ${engagementId}` +
      `${finalStatus ? ` — final outcome ${finalStatus}` : ""}`
  }

  // The caller prints this string, so the degradation list rides along with the
  // report instead of living only in progress events and the audit log.
  const degradationBlock =
    degradations.length > 0
      ? `\n\n## Degraded coverage (${degradations.length} step(s))\n\n` +
        degradations.map((degradation) => `- ${degradation}`).join("\n")
      : ""

  // Generate report from the persisted store, not the in-memory accumulation
  // (same reconciliation rule as `assess`: raw outputs must never inflate
  // confirmed counts). Goals re-render when Phase 2 persists the ledger.
  if (!finalExecutionError && !persistenceFailed) {
    const reportGen = new ReportGenerator()
    const report = reportGen.generateFromEngagement(
      engagementId,
      "markdown",
      store,
      persistedReportOptions(store, engagementId),
    )
    // Same reason as `assess`: a resumed run must leave its report on disk, not
    // only in the terminal that happened to be watching.
    try {
      const reportPath = reportGen.writeArtifact(engagementId, report, "markdown")
      return `${report}${degradationBlock}\n\nReport written: ${reportPath}`
    } catch (err) {
      console.warn(`Could not write the report artifact: ${(err as Error).message}`)
      return `${report}${degradationBlock}`
    }
  }

  const failureParts: string[] = []
  if (finalExecutionError) failureParts.push(finalExecutionError.message)
  if (finalDisconnectError && finalExecutionError !== finalDisconnectError) {
    failureParts.push(`worker disconnect failed: ${finalDisconnectError.message}`)
  }
  if (persistenceFailed) {
    failureParts.push(`required persistence failed — ${persistenceErrors.join("; ")}`)
  }
  const failure = failureParts.join("; ") || "unknown error"
  return `Resume failed: ${failure}${degradationBlock}`
}
