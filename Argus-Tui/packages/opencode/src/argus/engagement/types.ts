import type { ExecutionMode } from "../shared/types"
import type { FindingAnalysis, NormalizedFinding } from "../shared/types"

export type EngagementStatus =
  | "CREATED"
  | "RUNNING"
  | "PAUSED"
  /** A cooperative stop or operator interruption, not a failure. */
  | "INTERRUPTED"
  /** Every phase is terminal, but at least one failed, was skipped or partial. */
  | "PARTIAL"
  /** Completed, but explicit limitations remain (unverified candidates, unproven goal, partial phases, degraded steps). */
  | "COMPLETED_WITH_GAPS"
  /** A critical analysis dependency failed (LLM fallback, failed verification stage). */
  | "DEGRADED"
  | "COMPLETED"
  | "FAILED"
export type PhaseStatus = "PENDING" | "RUNNING" | "COMPLETED" | "PARTIAL" | "FAILED" | "SKIPPED"
export type FindingStatus = "PENDING" | "CONFIRMED" | "REJECTED" | "FINALIZED" | "DISMISSED"

export interface EngagementState {
  id: string
  target: string
  workflow: string
  workflowVersion: number
  status: EngagementStatus
  schemaVersion: number
  storageVersion: number
  /** Phase 4.4.3: Optimistic concurrency version. Incremented on every write.
   *  Callers should read the current version, make changes, then write with
   *  the same version. If the version changed between read and write, the
   *  write fails with a conflict error. */
  version: number
  createdAt: string
  updatedAt: string
}

/**
 * IEngagementStore — Interface for engagement storage.
 *
 * Abstracts the storage layer so consumers depend on the interface,
 * not the concrete implementation. This allows:
 *   1. Swapping the implementation (e.g. encrypted store for 14c)
 *   2. Mocking in tests
 *   3. The 14b dual-DB refactor without touching 7+ consumer files
 *
 * All methods that take an engagementId route to the per-engagement DB
 * when the store implements 14b's dual-DB architecture.
 */
export interface IEngagementStore {
  close(): void
  registerExitHandler(): void

  // ── Engagement CRUD (root DB) ──
  createEngagement(target: string, workflow: string): EngagementState
  getEngagement(id: string): EngagementState | null
  saveEngagement(engagement: EngagementState): void
  updateStatus(id: string, status: EngagementStatus): void
  listEngagements(): EngagementState[]
  /** Mark CREATED/RUNNING/PAUSED rows INTERRUPTED on exit; returns their ids. */
  closeOpenEngagements(reason?: string): string[]

  // ── Checkpoints (per-engagement DB, Stage 6.2) ──
  saveCheckpoint(checkpoint: import("./checkpoint").EngagementCheckpoint): void
  getLatestCheckpoint(engagementId: string): import("./checkpoint").EngagementCheckpoint | null

  // ── Phases (per-engagement DB) ──
  savePhases(id: string, records: PhaseRecord[]): void
  savePhase(engagementId: string, record: PhaseRecord): void
  getPhases(id: string): PhaseRecord[]

  // ── Findings ──
  saveFindings(engagementId: string, records: NormalizedFinding[]): void
  getFinding(id: string): NormalizedFinding | null
  getFindingEngagementId(findingId: string): string | null
  getFindings(engagementId: string): NormalizedFinding[]
  getFindingCountsByEngagementIds(ids: string[]): Map<string, { total: number; critical: number; confirmed: number }>

  // ── Audit log ──
  appendAuditLog(engagementId: string, eventType: string, message: string, metadata?: Record<string, unknown>): void
  getAuditLog(engagementId: string): Array<{ id: string; eventType: string; message: string; metadata: Record<string, unknown>; createdAt: number }>

  // ── Evidence ──
  saveEvidencePackage(id: string, findingId: string, packageHash: string): void
  getEvidencePackages(findingId: string): Array<{ id: string; packageHash: string; createdAt: number }>
  getEvidenceByEngagement(engagementId: string): Array<{
    findingId: string
    findingTitle: string
    packages: Array<{
      id: string
      packageHash: string
      createdAt: number
      artifacts: Array<{ id: string; path: string; type: string; sizeBytes: number }>
    }>
  }>
  getEvidenceCountsByEngagement(engagementId: string): Record<string, number>

  // ── Artifacts ──
  saveArtifact(id: string, packageId: string, path: string, sha256: string, sizeBytes: number, type: string): void
  getArtifacts(packageId: string): Array<{ id: string; path: string; sha256: string; sizeBytes: number; type: string }>

  // ── Engagement detail (bundled query) ──
  getEngagementDetail(engagementId: string): {
    engagement: EngagementState
    findings: NormalizedFinding[]
    evidence: ReturnType<IEngagementStore["getEvidenceByEngagement"]>
    auditLog: ReturnType<IEngagementStore["getAuditLog"]>
  } | null

  // ── Workflow snapshots ──
  saveWorkflowSnapshot(id: string, engagementId: string, workflowName: string, workflowVersion: number, workflowYaml: string): void
  getWorkflowSnapshots(engagementId: string): Array<{ id: string; workflowName: string; workflowVersion: number; workflowYaml: string; createdAt: number }>

  // ── Extracted credentials ──
  saveExtractedCredentials(engagementId: string, credentials: Array<{
    id: string
    credentialType: string
    value: string
    sourceFindingType: string
    sourceEndpoint: string
    confidence: number
  }>): void
  markCredentialReplayed(engagementId: string, credentialId: string, target: string, success: boolean): void
  getExtractedCredentials(engagementId: string): Array<{
    id: string
    credentialType: string
    value: string
    sourceFindingType: string
    sourceEndpoint: string
    confidence: number
    replayed: boolean
    replayTarget: string | null
    replaySuccess: boolean | null
    createdAt: number
  }>

  // ── Finding analysis ──
  saveFindingAnalysis(analysis: FindingAnalysis): void
  getFindingAnalysis(findingId: string): FindingAnalysis | null
  deleteFindingAnalysis(findingId: string): void
  getValidAnalysis(findingId: string): FindingAnalysis | null

  // ── Self-maintenance repair records (root DB) ──
  saveRepairRecord(record: Record<string, unknown>): void
  getRepairRecord(id: string): Record<string, unknown> | null
  listRepairRecords(filter?: { status?: string; fingerprint?: string; engagementId?: string; limit?: number }): Array<Record<string, unknown>>
  appendRepairEvent(repairId: string, kind: string, detail: string, metadata?: Record<string, unknown>): void
  getRepairEvents(repairId: string): Array<{ id: string; repairId: string; kind: string; detail: string; metadata?: Record<string, unknown>; createdAt: number }>
}

export interface PhaseRecord {
  id: string
  engagementId: string
  name: string
  status: PhaseStatus
  capabilities: string[]
  executionMode: ExecutionMode
  startedAt?: string
  completedAt?: string
  error?: string
  replanCycle: boolean
  /**
   * Stable identity of the logical ReAct execution for this engagement run.
   *
   * A restarted Python worker gets a new ephemeral `session_id`; this id is
   * what lets it resume the same execution instead of starting another one.
   * Persisted before the first tool runs, so a crash mid-phase can be resumed.
   */
  continuityId?: string
}
