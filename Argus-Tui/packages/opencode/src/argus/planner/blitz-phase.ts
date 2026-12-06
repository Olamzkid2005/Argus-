/**
 * Blitz phase execution — the TypeScript side of adaptive delegation.
 *
 * The orchestration itself lives in the Python worker (`agent/blitz/`), where
 * the LLM service, tool registry, evidence store and AEE execution boundary
 * already are. This module is the contract between the phase loop and that
 * supervisor, plus the normalisation of its reports into the platform's
 * `PhaseExecutionResult`.
 *
 * A phase that cannot be Blitz-orchestrated returns `null`. The caller then runs
 * the ordinary phase and records the degradation — an ordinary phase is never
 * reported as a successful Blitz phase.
 */

import type { NormalizedFinding, PhaseExecutionRequest, PhaseExecutionResult } from "./types"
import type { HybridActionOutcome } from "./executor"
import type { ProgressEvent } from "../shared/progress"
import type { WorkersBridge } from "../bridge/mcp-client"
import type { ToolRegistry } from "../workflows/tool-registry"
import type { Capability } from "../shared/capabilities"
import { normalizeParsedFinding } from "./executor"

export interface BlitzToolExecution {
  execution_id: string
  tool: string
  success: boolean
  status?: string
  target?: string
  duration_ms?: number
  findings_count?: number
  error?: string
}

export interface BlitzAgentReport {
  agent_id: string
  role: string
  phase: string
  objective: string
  status: string
  summary?: string
  findings?: Array<Record<string, unknown>>
  evidence_refs?: string[]
  tool_executions?: BlitzToolExecution[]
  coverage?: Record<string, unknown>
  unresolved?: string[]
  errors?: string[]
  duration_ms?: number
}

export interface BlitzPhaseResponse {
  phase: string
  engagement_id?: string
  activated: boolean
  degraded: boolean
  degraded_reason?: string
  cancelled?: boolean
  decision?: {
    delegate: boolean
    reasoning: string
    agents: Array<{ id: string; role: string; objective: string }>
  } | null
  waves?: Array<{ wave: number; agents: Array<{ id: string; role: string }> }>
  reports?: BlitzAgentReport[]
  findings?: Array<Record<string, unknown>>
  synthesis?: {
    agents?: number
    findings_total?: number
    confirmed?: number
    suspected?: number
    duplicates_removed?: number
    conflicts?: unknown[]
    gaps?: string[]
    provenance?: unknown[]
  }
  tools_executed?: string[]
  errors?: string[]
  duration_ms?: number
}

export interface BlitzObserver {
  (activity: {
    kind:
      | "started"
      | "decision"
      | "wave"
      | "agent"
      | "synthesis"
      | "degraded"
      | "cancelled"
      | "completed"
      | "no_delegation"
    phase: string
    message: string
    agentId?: string
    role?: string
    agentCount?: number
  }): void
}

export interface BlitzPhaseDeps {
  bridge: WorkersBridge
  toolRegistry: ToolRegistry
  phase: PhaseExecutionRequest
  /** Remaining wall-clock budget for this phase, in ms. */
  remainingMs: number
  emitProgress: (event: ProgressEvent) => void
  observe: BlitzObserver
  /** Cooperative stop, polled while the worker orchestrates the phase. */
  shouldCancel?: () => boolean
}

/** Env-configured RPC ceiling for one Blitz phase (default 35 minutes). */
export function blitzRpcTimeoutMs(env: NodeJS.ProcessEnv = process.env): number {
  const raw = env.ARGUS_BLITZ_RPC_TIMEOUT_MS
  const parsed = raw === undefined || raw === "" ? Number.NaN : Number(raw)
  return Number.isFinite(parsed) && parsed > 0 ? parsed : 2_100_000
}

function actionOutcome(report: BlitzAgentReport): "succeeded-with-findings" | "succeeded-empty" | "failed" | "timed-out" | "skipped" {
  const status = (report.status ?? "").toLowerCase()
  if (status === "timeout") return "timed-out"
  if (status === "failed" || status === "cancelled") return "failed"
  if (status === "skipped") return "skipped"
  return (report.findings?.length ?? 0) > 0 ? "succeeded-with-findings" : "succeeded-empty"
}

/**
 * Ask the worker to run one phase through the adaptive Blitz supervisor.
 *
 * @returns the phase result, or `null` when adaptive orchestration did not run
 *          (so the caller must execute the ordinary phase and say so).
 */
export async function runBlitzPhase(deps: BlitzPhaseDeps): Promise<PhaseExecutionResult | null> {
  const { bridge, toolRegistry, phase, remainingMs, emitProgress, observe, shouldCancel } = deps
  const phaseId = phase.phaseId
  const engagementId = phase.config?.engagementId as string | undefined
  const started = Date.now()

  const degrade = (reason: string): null => {
    observe({ kind: "degraded", phase: phase.name, message: reason })
    emitProgress({ type: "blitz_activity", phaseId, kind: "degraded", message: reason })
    return null
  }

  if (!engagementId) {
    return degrade("no engagement id on the phase — adaptive delegation needs an authorized engagement")
  }

  const capabilities = (phase.requiredCapabilities ?? []) as Capability[]
  const allowedTools = toolRegistry
    .selectBest(capabilities as any, phase.target)
    .map((tool) => tool.name)
  const timeout = Math.max(remainingMs, 60_000)

  observe({
    kind: "started",
    phase: phase.name,
    message: `Blitz phase ${phase.name} starting — the LLM decides the delegation plan`,
  })
  emitProgress({
    type: "blitz_activity",
    phaseId,
    kind: "started",
    message: `Blitz phase ${phase.name}: asking the phase supervisor how to delegate`,
  })

  let response: BlitzPhaseResponse
  // Cancellation is cooperative but not silent: the worker checks its own flag
  // between agents and tool runs, and the supervisor returns what it collected.
  let cancelSent = false
  const cancelTimer = shouldCancel
    ? setInterval(() => {
        if (cancelSent || !shouldCancel()) return
        cancelSent = true
        observe({
          kind: "cancelled",
          phase: phase.name,
          message: "Blitz: cancellation requested — agents stop at the next safe point",
        })
        void bridge.cancelAgent(engagementId).catch(() => {})
      }, 1500)
    : null
  try {
    if (cancelTimer && shouldCancel!()) {
      cancelSent = true
      void bridge.cancelAgent(engagementId).catch(() => {})
    }
    response = await bridge.blitzPhase(
      {
        engagement_id: engagementId,
        phase: phase.name,
        target: phase.target,
        capabilities,
        allowed_tools: allowedTools,
        phase_index: phase.config?.phaseIndex as number | undefined,
        phase_total: phase.config?.phaseTotal as number | undefined,
        cache_mode: phase.config?.cacheMode as string | undefined,
      },
      Math.min(blitzRpcTimeoutMs(), timeout + 120_000),
    )
  } catch (error) {
    return degrade(`blitz RPC failed: ${(error as Error).message}`)
  } finally {
    if (cancelTimer) clearInterval(cancelTimer)
  }

  if (!response || response.activated !== true || response.degraded) {
    return degrade(
      response?.degraded_reason
        ? `adaptive delegation unavailable: ${response.degraded_reason}`
        : "adaptive delegation did not activate",
    )
  }

  const reports = response.reports ?? []
  const decision = response.decision
  if (decision) {
    const roles = decision.agents.map((agent) => agent.role).join(", ") || "none"
    observe({
      kind: "decision",
      phase: phase.name,
      agentCount: decision.agents.length,
      message:
        `Blitz decision (${phase.name}): ${decision.delegate ? `${decision.agents.length} agent(s)` : "no delegation"}` +
        (decision.delegate ? ` — ${roles}` : "") +
        (decision.reasoning ? ` (${decision.reasoning.slice(0, 180)})` : ""),
    })
    emitProgress({
      type: "blitz_activity",
      phaseId,
      kind: "decision",
      message: `Blitz: ${decision.delegate ? `${decision.agents.length} agent(s): ${roles}` : "no delegation"}`,
    })
  }

  for (const wave of response.waves ?? []) {
    if (wave.wave === 0) continue
    observe({
      kind: "wave",
      phase: phase.name,
      message: `Blitz wave ${wave.wave + 1}: ${wave.agents.length} additional agent(s) after reviewing results`,
    })
  }

  for (const report of reports) {
    observe({
      kind: "agent",
      phase: phase.name,
      agentId: report.agent_id,
      role: report.role,
      message: `Blitz agent ${report.agent_id} (${report.role}) finished ${report.status} — ` +
        `${report.findings?.length ?? 0} finding(s), ${report.tool_executions?.length ?? 0} tool run(s)`,
    })
    emitProgress({
      type: "blitz_activity",
      phaseId,
      kind: "agent",
      agentId: report.agent_id,
      role: report.role,
      message: `${report.role ?? report.agent_id}: ${report.status} — ${report.findings?.length ?? 0} finding(s)`,
    })
  }

  if (!decision?.delegate || reports.length === 0) {
    // The supervisor judged that this phase does not need delegation. That is a
    // successful Blitz decision, not a Blitz phase: the ordinary phase still
    // runs its tools.
    observe({
      kind: "no_delegation",
      phase: phase.name,
      message: `Blitz: the supervisor chose no delegation for ${phase.name} — running the phase normally`,
    })
    return null
  }

  const findings: NormalizedFinding[] = []
  for (const raw of response.findings ?? []) {
    const tool = typeof raw.tool === "string" ? raw.tool : "blitz"
    const normalized = normalizeParsedFinding(raw, tool, phaseId)
    // Provenance that survives storage: the persisted `tool` column names the
    // agent that discovered the finding, while `source` keeps the real tool.
    if (raw.source_agent) {
      normalized.tool = `blitz:${String(raw.source_agent)}`
      normalized.source = tool
    }
    if (raw.source_role) normalized.description = `${normalized.description}\n\nDiscovered by Blitz agent ${String(raw.source_agent)} (${String(raw.source_role)}).`
    findings.push(normalized)
  }

  const errors: string[] = [...(response.errors ?? [])]
  if (response.cancelled) errors.push("Blitz phase was cancelled")
  const failedAgents = reports.filter(
    (report) => !["succeeded-with-findings", "succeeded-empty"].includes(actionOutcome(report)),
  )
  const status: PhaseExecutionResult["status"] = response.cancelled
    ? "partial"
    : findings.length === 0 && failedAgents.length === reports.length
      ? "failed"
      : failedAgents.length > 0
        ? "partial"
        : "completed"

  const actionRecords = reports.flatMap((report) =>
    (report.tool_executions ?? []).map((execution) => ({
      tool: execution.tool,
      capability: (capabilities[0] ?? "vulnerability_scanning") as Capability,
      outcome: (execution.success
        ? (execution.findings_count ?? 0) > 0
          ? "succeeded-with-findings"
          : "succeeded-empty"
        : "failed") as HybridActionOutcome,
      detail: `${report.agent_id} (${report.role})${execution.error ? `: ${execution.error}` : ""}`,
      reasoning: `Blitz agent ${report.agent_id} (${report.role}) — ${report.objective}`,
      source: "blitz" as const,
    })),
  )

  const synthesis = response.synthesis
  if (synthesis) {
    const line =
      `Blitz synthesis (${phase.name}): ${synthesis.agents ?? reports.length} agent(s), ` +
      `${synthesis.findings_total ?? findings.length} finding(s) ` +
      `(${synthesis.confirmed ?? 0} confirmed, ${synthesis.suspected ?? 0} suspected), ` +
      `${synthesis.duplicates_removed ?? 0} duplicate(s) removed, ` +
      `${synthesis.conflicts?.length ?? 0} conflict(s), ${synthesis.gaps?.length ?? 0} gap(s)`
    observe({ kind: "synthesis", phase: phase.name, message: line })
    emitProgress({ type: "blitz_activity", phaseId, kind: "synthesis", message: line })
  }

  observe({
    kind: "completed",
    phase: phase.name,
    message: `Blitz phase ${phase.name} finished ${status} — ${findings.length} finding(s) from ${reports.length} agent(s)`,
  })

  return {
    phaseId,
    status,
    findings,
    artifacts: [],
    errors,
    durationMs: response.duration_ms ?? Date.now() - started,
    actionRecords,
  }
}
