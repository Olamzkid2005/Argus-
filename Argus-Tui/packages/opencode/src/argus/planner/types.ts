import { Capability } from "./capabilities"
import { Severity, Confidence } from "../shared/types"
import type {
  TargetType,
  AuthState,
  ExecutionMode,
  ErrorRecovery,
  CredentialRef,
  NormalizedFinding,
  EvidencePackage,
  ArtifactRef,
  ArtifactType,
} from "../shared/types"
import type { ProgressEvent } from "../shared/progress"

export { Severity, Confidence }
export type {
  TargetType,
  AuthState,
  ExecutionMode,
  ErrorRecovery,
  CredentialRef,
  NormalizedFinding,
  EvidencePackage,
  ArtifactRef,
  ArtifactType,
}

export interface WorkflowDefinition {
  name: string
  label: string
  version: number
  phases: PhaseDefinition[]
  approval_required?: Record<string, boolean>
}

export interface PhaseDefinition {
  name: string
  required_capabilities: Capability[]
  execution: ExecutionMode
  error_recovery: ErrorRecovery
  approval_gate?: string
}

export interface PhaseExecutionRequest {
  phaseId: string
  name: string
  workflowName: string
  target: string
  requiredCapabilities: Capability[]
  credentials?: CredentialRef[]
  config: Record<string, unknown>
  previousPhaseResults: PhaseExecutionResult[]
  approvalGateName?: string
  /**
   * The workflow author's recovery policy for this phase
   * ("fail_fast" | "retry_once_then_skip" | "skip_and_continue").
   * The executor honors this; when absent it infers a policy from the
   * tool's own flags (destructive / requires_auth).
   */
  errorRecovery?: ErrorRecovery
  execution?: "deterministic" | "llm_driven"
  /** Whether tools in this phase execute in parallel or sequentially.
   *  Drawn from the workflow YAML `execution` property. */
  toolExecution?: "parallel" | "sequential" | "llm_driven"
  replanCycle?: boolean
}

export interface PhaseExecutionResult {
  phaseId: string
  status: "completed" | "failed" | "skipped" | "partial"
  findings: NormalizedFinding[]
  artifacts: ArtifactRef[]
  errors: string[]
  durationMs: number
  hypotheses?: Hypothesis[]
  /** Tool-level provenance for the actions issued while running this phase. */
  actionRecords?: import("./executor").HybridActionRecord[]
  /**
   * Blitz orchestration failures that made this phase fall back to ordinary
   * execution. Propagated into the run's `degradations` so a fallback is never
   * reported as a clean Blitz phase.
   */
  degradations?: string[]
  /** Shared token-allowance state when this phase ran through Blitz. */
  usage?: {
    max_total_tokens?: number
    tokens_used?: number
    remaining?: number
    uncapped?: boolean
    exhausted?: boolean
  }
}

export interface AssessmentPlan {
  workflow: string
  phases: PhaseExecutionRequest[]
  errorRecovery: Record<string, ErrorRecovery>
  planCreatedAt: string
  /**
   * Phases the planner had to drop before execution, with the reason
   * (e.g. a capability no installed tool provides). Carried on the plan so
   * the runner can report degraded coverage instead of silently losing it.
   */
  degradations?: string[]
}

export interface Hypothesis {
  id: string
  description: string
  confidence: number
  status: string
  /**
   * Capability that would verify or refute this hypothesis, set by
   * deterministic synthesis or an attributing worker. Honored directly by
   * `capabilitiesFromHypotheses` alongside the keyword fallback.
   */
  suggestedCapability?: string
}

/** An attack chain detected by the Python AttackGraph engine. */
export interface AttackChain {
  chain_id: string
  name: string
  severity: string
  correlation_factor: number
  prerequisite_type: string
  chain_type: string
  description: string
}

/** An exploitation phase plan derived from an attack chain. */
export interface ChainPhasePlan {
  chain_id: string
  name: string
  severity: string
  risk_score: number
  prerequisite_finding_types: string[]
  suggested_capabilities: string[]
  description: string
}

/** 
 * Full attack graph snapshot for frontend visualization.
 * Mirrors the output of AttackGraph.to_snapshot_dict() on the Python side.
 */
export interface AttackGraphSnapshot {
  /** Attack paths with risk scores, nodes, edges, and optional chain membership */
  paths: AttackPathData[]
  /** Summary metadata computed from the graph */
  metadata: {
    totalPaths: number
    totalFindings: number
    highestRiskScore: number
    chainsDetected: number
  }
}

/** A single node in the attack graph (vulnerability or endpoint). */
export interface GraphNodeData {
  id: string
  type: "vulnerability" | "endpoint"
  data: {
    type?: string
    severity?: string
    endpoint?: string
    source_tool?: string
    url?: string
  }
  cvss: number | null
  confidence: number | null
  prerequisites: string[]
  downstream_impacts: string[]
}

/** An edge connecting two graph nodes. */
export interface GraphEdgeData {
  from_node: string
  to_node: string
  type: string
  correlation_factor: number
  relationship_type: string
}

/** A single attack path with risk score and optional chain membership. */
export interface AttackPathData {
  risk_score: number
  nodes: GraphNodeData[]
  edges: GraphEdgeData[]
  chain_id?: string
  chain_name?: string
  /** Optional exploit script generated by ChainExploitGenerator. */
  chain_exploit_script?: string | {
    script?: string
    exploit_script?: string
    steps?: Array<{ summary?: string; step?: string }>
    impact_summary?: string
  }
  /** Optional verification result data. */
  verification?: {
    verified?: boolean
    passed?: boolean
    confidence?: string
    reason?: string
  }
}

export interface ReplanDiagnostics {
  /** Why phases/tools did not run (gate skips, missing creds, no usable tool). */
  skippedReasons?: string[]
  /** Tool/executor error strings from completed phases (truncated by caller). */
  toolErrors?: string[]
  /** Auth state observed by the runner (e.g. unauthenticated, credential_roles). */
  authState?: string
  /** Whether attacker/victim credentials were configured for this run. */
  credsConfigured?: boolean
  /** Whether the run is attached to an interactive TTY (destructive gates block otherwise). */
  interactive?: boolean
}

export interface PlannerContext {
  target: string
  targetType: TargetType
  authState: AuthState
  techStack?: string[]
  findings: NormalizedFinding[]
  executedCapabilities: Set<Capability>
  insertedPhases: Set<string>
  replanCount: number
  maxReplans?: number
  hypotheses?: Hypothesis[]
  /**
   * Attack chains detected by the Python attack graph engine.
   * Reserved for future TUI display of detected chains. Currently
   * only `chainPlans` is consumed by the planner's replan() method.
   */
  attackChains?: AttackChain[]
  /** Chain-derived phase plans to insert as exploitation steps. */
  chainPlans?: ChainPhasePlan[]
  /**
   * Capabilities suggested by LLM analysis (from handle_phase_complete).
   * These are fed into replan() so the planner can apply its own
   * deduplication, tool selection, and gate evaluation logic.
   */
  llmSuggestedCapabilities?: string[]
  /** LLM reasoning text from handle_phase_complete analysis. */
  llmReasoning?: string
  /**
   * LLM-specific replan counter — independent from rule-based replanCount.
   * Tracks how many times the LLM has triggered phase insertion.
   */
  llmReplanCount?: number
  /**
   * Max replan cycles for LLM-driven replanning.
   * Defaults to MAX_REPLANS (10) if not set.
   */
  llmMaxReplans?: number
  /** Optional progress callback for emitting structured events to the TUI. */
  onProgress?: (event: ProgressEvent) => void
  /**
   * Specific tool names the replan LLM selected from the eligible-tool
   * catalogue. Carried on the context so regular replan phases can pin them
   * in `config.preferredTools` for the executor.
   */
  preferredTools?: string[]
  /**
   * Execution blockers the findings list alone cannot show: gate skips,
   * tool errors, missing creds, non-TTY auto-skips. Fed to the replan LLM
   * so it can diagnose "why so few findings" instead of re-suggesting
   * already-run work. Optional: absent means "no diagnostics collected".
   */
  executionDiagnostics?: ReplanDiagnostics
  /**
   * Skill ids already attached to the engagement's phases. Replanning passes
   * them so the same document is not re-selected for a later phase; skills are
   * guidance, and one copy is enough.
   */
  usedSkillIds?: string[]
}
