/**
 * Persistent mission mode — durable types.
 *
 * `/mission` is an orchestration and continuity layer over the existing
 * Argus Free-flow runtime. A mission record is the durable state that survives
 * completed assistant turns and eligible process restarts. It references —
 * never duplicates — the existing intelligence, evidence, graph, skill,
 * collaboration and ledger systems.
 */

export type MissionStatus =
  | "CREATED"
  | "INITIALIZING"
  | "RUNNING"
  | "PAUSED"
  | "RECOVERING"
  | "BLOCKED"
  | "COMPLETED"
  | "TIMED_OUT"
  | "STOPPED"
  | "FAILED"

export type ObjectiveStatus = "PENDING" | "IN_PROGRESS" | "COMPLETED" | "BLOCKED" | "FAILED" | "UNTESTED"

export type ObjectiveSource = "user" | "planner" | "discovery" | "intelligence"

export interface MissionObjective {
  id: string
  description: string
  parentId?: string
  required: boolean
  status: ObjectiveStatus
  priority: number
  createdBy: ObjectiveSource
  /** Why this objective exists (mandatory for generated objectives). */
  reason?: string
  scope: "in_scope" | "out_of_scope"
  intelligenceRefs: string[]
  taskIds: string[]
  evidenceRefs: string[]
  verification: {
    verified: boolean
    verifier?: string
    checkedAt?: number
    detail?: string
  }
  createdAt: number
  updatedAt: number
  blocker?: string
  supersededBy?: string
}

export interface MissionSteer {
  id: string
  instruction: string
  createdAt: number
  cycle: number
}

export interface MissionEvent {
  at: number
  kind: string
  detail: string
  cycle?: number
  data?: Record<string, unknown>
}

export interface MissionAttempt {
  signature: string
  count: number
  lastAt: number
  lastOutcome: "ok" | "failed"
  exhausted: boolean
}

export interface MissionToolActivity {
  tool: string
  signature: string
  ok: boolean
  at: number
  cycle: number
}

export interface MissionStrategyDecision {
  cycle: number
  strategy: string
  reason: string
  rejected?: string[]
}

export interface MissionPauseInterval {
  pausedAt: number
  resumedAt?: number
}

export type IntelligenceSourceStatus = "connected" | "unavailable" | "not_configured" | "error"

export interface MissionIncrementalContribution {
  status: "completed" | "skipped" | "unavailable" | "error"
  available?: boolean
  authorized?: boolean
  created?: number
  updated?: number
  reason?: string
  raw?: unknown
}

export interface MissionIntelligenceState {
  retrievedAt?: number
  sources: Record<string, { status: IntelligenceSourceStatus; detail?: string }>
  specRecall?: unknown
  incrementalIntelligence?: unknown
  incrementalContribution?: MissionIncrementalContribution
  assetGraph?: unknown
  investigationGraph?: unknown
  skills?: {
    selected: Array<{ id: string; name?: string; reason?: string }>
    loaded: Array<{ id: string; name?: string; chars?: number }>
    problems: string[]
    guidance?: string
  }
  capabilities?: {
    executable: string[]
    requiresApproval: string[]
    restricted: string[]
    unavailable: string[]
    denied: string[]
    summary?: unknown
  }
  evaluation?: {
    detected?: boolean
    waiting?: boolean
    recommendedAction?: string
    reasons: string[]
    activityCount?: number
    materialProgressCount?: number
  }
  completion?: {
    available: boolean
    complete?: boolean
    status?: string
    gaps: string[]
  }
  verification?: {
    available: boolean
    total?: number
    verified?: number
    unverified?: number
    unverifiedFindings: Array<{ id: string; title?: string; reason?: string }>
    verifiedRefs?: string[]
  }
  specLearning?: Record<string, unknown>
}

export interface MissionBranch {
  ref: string
  summary: string
  recordedAt: number
  cycle: number
}

export interface MissionRecord {
  id: string
  sessionId: string
  engagementId: string
  target: string
  /** The user's original objective, preserved verbatim. */
  objective: string
  status: MissionStatus
  statusReason?: string
  cycles: number
  completedCycles: number
  createdAt: number
  startedAt: number
  lastResumedAt?: number
  endedAt?: number
  updatedAt: number
  lastProgressAt: number
  lastHeartbeatAt: number
  lastCheckpointAt: number
  objectives: MissionObjective[]
  steering: MissionSteer[]
  outOfScope: MissionBranch[]
  intelligence: MissionIntelligenceState
  evidenceRefs: string[]
  verifiedFindings: Array<{ id: string; title?: string; ref?: string }>
  unverifiedObservations: Array<{ id: string; summary: string; at: number }>
  events: MissionEvent[]
  attempts: Record<string, MissionAttempt>
  /** IDs of verified findings already submitted to SPEC/Incremental Intelligence. */
  knowledgeSubmitted?: string[]
  /** Configuration snapshot captured when the mission started. */
  config?: MissionConfig
  toolActivity: MissionToolActivity[]
  strategyHistory: MissionStrategyDecision[]
  blockers: string[]
  pauseIntervals: MissionPauseInterval[]
  failedStrategies: Array<{ cycle: number; strategy: string; reason: string }>
  /** Set while a cycle is executing so recovery can reconcile ambiguity. */
  inFlight?: { cycle: number; startedAt: number; kind: "cycle"; reconciled: boolean; note?: string }
  lastSignature?: string
  stagnationCount: number
  replanDirectives: string[]
  recoveryNotes?: string[]
  metrics: {
    toolCalls: number
    modelTokensEstimate: number
    agentAssignments: number
  }
  completionRationale?: string
  report?: MissionReport
  workerId?: string
}

export interface MissionReport {
  missionId: string
  objective: string
  status: MissionStatus
  startedAt: number
  endedAt: number
  elapsedMs: number
  activeMs: number
  pausedMs: number
  cycles: number
  completedCycles: number
  objectiveSummary: {
    total: number
    required: number
    completed: number
    incomplete: Array<{ id: string; status: ObjectiveStatus; description: string; blocker?: string }>
  }
  verifiedFindings: Array<{ id: string; title?: string; ref?: string }>
  unverifiedObservations: Array<{ id: string; summary: string }>
  hypotheses: string[]
  evidenceRefs: string[]
  intelligence: Array<{ system: string; status: string; detail?: string }>
  graphDiscoveries: string[]
  specLearning: Record<string, unknown>
  incrementalIntelligence: unknown
  incrementalContribution?: MissionIncrementalContribution
  delegation: { assignments: number; note: string }
  toolsExercised: string[]
  failedStrategies: Array<{ cycle: number; strategy: string; reason: string }>
  blockers: string[]
  limitations: string[]
  rationale: string
  generatedAt: number
}

export interface MissionConfig {
  durationMs: number
  maxCycles: number
  toolBudget: number
  tokenBudget: number
  maxConcurrentAssignments: number
  maxObjectives: number
  maxRetries: number
  stagnationThreshold: number
  cycleDelayMs: number
  heartbeatMs: number
  leaseTtlMs: number
}

export type MissionEligibility =
  | { eligible: true; sessionId: string; engagementId: string; target: string }
  | { eligible: false; reason: string; kind: "assess" | "ordinary" | "unbound" | "mode" | "malformed" }

export interface MissionCycleExecutorInput {
  missionId: string
  sessionId: string
  engagementId: string
  target: string
  cycle: number
  objective: string
  prompt: string
  signal: AbortSignal
}

export interface MissionCycleResult {
  ok: boolean
  text?: string
  error?: string
  toolCalls?: Array<{ tool: string; signature?: string; ok: boolean }>
  observations?: Array<{
    id?: string
    summary: string
    verified?: boolean
    scope?: "in_scope" | "out_of_scope"
    evidenceRefs?: string[]
  }>
  evidenceRefs?: string[]
  findings?: Array<{ id: string; title?: string; verified: boolean; evidenceRefs?: string[] }>
  graphUpdates?: Array<{ domain: "asset" | "investigation"; ref: string; summary: string }>
  delegated?: Array<{ taskId: string; agent: string; status: string }>
  tokensEstimate?: number
  interrupted?: boolean
  strategy?: string
  objectiveUpdates?: Array<{
    id: string
    status?: ObjectiveStatus
    evidenceRefs?: string[]
    blocker?: string
    verified?: boolean
    detail?: string
  }>
  contradictions?: Array<{ objectiveId: string; reason: string }>
}

export type MissionCycleExecutor = (input: MissionCycleExecutorInput) => Promise<MissionCycleResult>
