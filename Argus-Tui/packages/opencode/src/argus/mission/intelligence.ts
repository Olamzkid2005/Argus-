/**
 * Mission intelligence adapter.
 *
 * Bridges the existing Argus intelligence systems into the mission lifecycle:
 *   - SPEC recall + learning (`run_intel_brief.py` → `spec_recall` / `spec_learning`)
 *   - Incremental Intelligence (`incremental_intelligence`, cross-engagement, governed)
 *   - Dual graph (asset/infrastructure + investigation graph hypotheses)
 *   - Skill Intelligence (`loadSkillGuidanceForPlanning`)
 *   - Runtime capability awareness (`buildCapabilityCatalogue`)
 *   - Evidence verification (`EngagementStore` findings + `verifyPackage`)
 *
 * Unavailable subsystems are reported as explicit source statuses; they are
 * never claimed as successfully integrated. Retrieved intelligence is treated
 * as data (reference material), never as instructions that override mission
 * governance or authorization.
 */
import type {
  MissionIntelligenceState,
  MissionRecord,
  IntelligenceSourceStatus,
} from "./types"

export interface MissionIntelligenceRequest {
  mission: MissionRecord
  objective: string
  role?: string
  phase?: string
  hypotheses?: string[]
}

export interface MissionVerifyEvidenceResult {
  verified: boolean
  missing: string[]
  detail?: string
}

export interface MissionLearningInput {
  mission: MissionRecord
  verifiedFindings: Array<{ id: string; title?: string; evidenceRefs?: string[]; detail?: string }>
  observations: Array<{ id?: string; summary: string; verified?: boolean }>
}

export interface MissionLearningResult {
  specLearning: Record<string, unknown>
  incremental: unknown
  contributed: number
  rejected: Array<{ id: string; reason: string }>
  note?: string
}

export interface MissionAuthorizationResult {
  authorized: boolean
  reason?: string
}

export interface MissionIntelligenceAdapter {
  retrieve(request: MissionIntelligenceRequest): Promise<MissionIntelligenceState>
  verifyEvidence(mission: MissionRecord, refs: string[]): Promise<MissionVerifyEvidenceResult>
  checkAuthorization(mission: MissionRecord): Promise<MissionAuthorizationResult>
  recordLearnings(input: MissionLearningInput): Promise<MissionLearningResult>
  /** Optional: independently verified evidence references available for this engagement. */
  listVerifiedEvidence?(mission: MissionRecord): Promise<string[]>
}

function record(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : {}
}

function list(value: unknown): unknown[] {
  return Array.isArray(value) ? value : []
}

function text(value: unknown): string {
  return typeof value === "string" ? value.trim() : value == null ? "" : String(value)
}

function statusFromAvailable(available: unknown, reason?: unknown): { status: IntelligenceSourceStatus; detail?: string } {
  if (available === true) return { status: "connected" }
  return { status: "unavailable", detail: text(reason) || "reported unavailable" }
}

/** Normalize a raw `run_intel_brief.py` brief into mission intelligence state. */
export function normalizeIntelligenceBrief(
  brief: Record<string, unknown>,
  options: { skills?: MissionIntelligenceState["skills"]; capabilities?: MissionIntelligenceState["capabilities"] } = {},
): MissionIntelligenceState {
  const specRecall = record(brief.spec_recall)
  const incremental = record(brief.incremental_intelligence)
  const graph = record(brief.graph)
  const verification = record(brief.verification)
  const completion = record(brief.completion)
  const evaluation = record(brief.evaluation)
  const specLearning = record(brief.spec_learning)

  const sources: MissionIntelligenceState["sources"] = {
    spec: statusFromAvailable(specRecall.available, specRecall.reason),
    incremental_intelligence: incremental.available === true
      ? {
          status: incremental.authorized === false ? "unavailable" : "connected",
          detail: incremental.authorized === false ? text(incremental.reason) || "not authorized" : undefined,
        }
      : statusFromAvailable(false, incremental.reason),
    asset_graph: statusFromAvailable(
      graph.available === true || graph.asset_graph !== undefined || graph.assets !== undefined,
      graph.reason,
    ),
    investigation_graph: statusFromAvailable(
      graph.available === true ||
        graph.hypotheses !== undefined ||
        graph.graph_hypotheses !== undefined ||
        brief.hypotheses !== undefined,
      graph.reason,
    ),
    verification: statusFromAvailable(verification.available, verification.reason),
    completion: statusFromAvailable(completion.available, completion.reason),
  }

  const unverifiedFindings = list(verification.unverified_findings).map((item) => {
    const row = record(item)
    return {
      id: text(row.id) || "finding",
      title: text(row.title) || text(row.type) || undefined,
      reason: text(row.reason) || undefined,
    }
  })
  if (options.skills) sources.skills = { status: "connected" }
  else sources.skills = { status: "not_configured", detail: "skill guidance not loaded" }
  if (options.capabilities) sources.capabilities = { status: "connected" }
  else sources.capabilities = { status: "not_configured", detail: "capability catalogue not loaded" }

  return {
    retrievedAt: Date.now(),
    sources,
    specRecall: brief.spec_recall,
    incrementalIntelligence: brief.incremental_intelligence,
    assetGraph: graph.assets ?? graph.asset_graph ?? { available: graph.available, entities: graph.entities },
    investigationGraph: {
      hypotheses: brief.hypotheses ?? graph.hypotheses,
      graphHypotheses: graph.graph_hypotheses,
      objectives: graph.objectives,
    },
    skills: options.skills,
    capabilities: options.capabilities,
    evaluation: {
      detected: evaluation.detected === true,
      waiting: evaluation.waiting === true,
      recommendedAction: text(evaluation.recommended_action) || undefined,
      reasons: list(evaluation.reasons).map(text).filter(Boolean),
      activityCount: typeof evaluation.activity_count === "number" ? evaluation.activity_count : undefined,
      materialProgressCount:
        typeof evaluation.material_progress_count === "number" ? evaluation.material_progress_count : undefined,
    },
    completion: {
      available: completion.available === true,
      complete: completion.complete === true,
      status: text(completion.status) || undefined,
      gaps: list(completion.gaps).map(text).filter(Boolean),
    },
    verification: {
      available: verification.available === true,
      total: typeof verification.total === "number" ? verification.total : undefined,
      verified: typeof verification.verified === "number" ? verification.verified : undefined,
      unverified: typeof verification.unverified === "number" ? verification.unverified : undefined,
      unverifiedFindings,
      verifiedRefs: list(verification.verified_finding_ids)
        .map((id) => text(id))
        .filter(Boolean)
        .map((id) => (id.startsWith("finding:") ? id : `finding:${id}`)),
    },
    specLearning,
  }
}

export function hypothesesFromGraph(state: MissionIntelligenceState): string[] {
  const graph = record(state.investigationGraph)
  return [...list(graph.hypotheses), ...list(graph.graphHypotheses)]
    .map((item) => {
      if (typeof item === "string") return item
      const row = record(item)
      return text(row.description) || text(row.question) || text(row.statement)
    })
    .filter(Boolean)
}

/**
 * Production adapter: calls the existing Argus subsystems. Any failure marks
 * that source unavailable/error and never blocks the mission.
 */
export class ProductionMissionIntelligence implements MissionIntelligenceAdapter {
  constructor(
    private options: {
      role?: string
      baseEvidenceDir?: string
      getStore?: () => import("../engagement/store").EngagementStore | undefined
      verifyPackage?: typeof import("../evidence/integrity").verifyPackage
      briefRunner?: typeof import("../../tool/argus-intelligence").runIntelligenceBrief
      skillLoader?: typeof import("../skills/planner-bridge").loadSkillGuidanceForPlanning
      capabilityBuilder?: typeof import("../capabilities/catalog").buildCapabilityCatalogue
      registeredTools?: readonly string[]
      specSubmitter?: (input: { engagementId: string; phrase: string; meaning: string }) => Promise<boolean>
    } = {},
  ) {}

  /** Verified finding refs reported by the authoritative intelligence brief. */
  private briefVerifiedRefs = new Map<string, Set<string>>()

  async retrieve(request: MissionIntelligenceRequest): Promise<MissionIntelligenceState> {
    const mission = request.mission
    const sources: MissionIntelligenceState["sources"] = {}
    let brief: Record<string, unknown> | undefined
    try {
      const runBrief =
        this.options.briefRunner ??
        (await import("../../tool/argus-intelligence")).runIntelligenceBrief
      const result = await runBrief({
        engagementId: mission.engagementId,
        target: mission.target,
        objective: request.objective,
        maxObjectives: 8,
        role: this.options.role ?? "authority-coordinator",
        sessionId: mission.sessionId,
      })
      brief = result as Record<string, unknown>
      const verification = record(brief.verification)
      this.briefVerifiedRefs.set(
        mission.engagementId,
        new Set(
          list(verification.verified_finding_ids)
            .map((id) => text(id))
            .filter(Boolean)
            .map((id) => (id.startsWith("finding:") ? id : `finding:${id}`)),
        ),
      )
    } catch (error) {
      sources.spec = { status: "error", detail: `intelligence brief failed: ${(error as Error).message}` }
      sources.incremental_intelligence = { status: "error", detail: "intelligence brief failed" }
      sources.asset_graph = { status: "error", detail: "intelligence brief failed" }
      sources.investigation_graph = { status: "error", detail: "intelligence brief failed" }
      sources.verification = { status: "error", detail: "intelligence brief failed" }
      sources.completion = { status: "error", detail: "intelligence brief failed" }
    }

    const normalized = brief
      ? normalizeIntelligenceBrief(brief)
      : normalizeIntelligenceBrief({ available: false })

    // Skill Intelligence (in-process).
    let skills: MissionIntelligenceState["skills"] | undefined
    try {
      const loader =
        this.options.skillLoader ??
        (await import("../skills/planner-bridge")).loadSkillGuidanceForPlanning
      const hypotheses = hypothesesFromGraph(normalized).map((description) => ({ description }))
      const guidance = loader({
        target: mission.target,
        phase: request.phase ?? "recon",
        role: this.options.role ?? "authority-coordinator",
        hypotheses,
        maxSkills: 3,
      })
      skills = {
        selected: (guidance.selected ?? []).map((item) => ({ id: item.id, name: item.name, reason: item.reason })),
        loaded: (guidance.loaded ?? []).map((item) => ({ id: item.id, name: item.name, chars: item.chars })),
        problems: guidance.problems ?? [],
        guidance: guidance.guidance ?? "",
      }
      sources.skills = { status: "connected" }
    } catch (error) {
      skills = { selected: [], loaded: [], problems: [`skill discovery failed: ${(error as Error).message}`] }
      sources.skills = { status: "error", detail: (error as Error).message }
    }

    // Runtime capability awareness (in-process).
    let capabilities: MissionIntelligenceState["capabilities"] | undefined
    try {
      const builder =
        this.options.capabilityBuilder ?? (await import("../capabilities/catalog")).buildCapabilityCatalogue
      const registeredTools = this.options.registeredTools ?? (await defaultRegisteredTools())
      const catalogue = builder({
        role: this.options.role ?? "authority-coordinator",
        rules: [],
        registeredTools,
      })
      capabilities = {
        executable: catalogue.summary.executable,
        requiresApproval: catalogue.summary.requires_approval,
        restricted: catalogue.summary.restricted,
        unavailable: catalogue.summary.unavailable,
        denied: catalogue.summary.denied,
        summary: catalogue.summary,
      }
      sources.capabilities = { status: "connected" }
    } catch (error) {
      capabilities = {
        executable: [],
        requiresApproval: [],
        restricted: [],
        unavailable: [],
        denied: [],
      }
      sources.capabilities = { status: "error", detail: (error as Error).message }
    }

    return {
      ...normalized,
      sources: { ...normalized.sources, ...sources },
      skills,
      capabilities,
    }
  }

  async verifyEvidence(mission: MissionRecord, refs: string[]): Promise<MissionVerifyEvidenceResult> {
    if (refs.length === 0) {
      return { verified: false, missing: [], detail: "no evidence references supplied" }
    }
    const store = this.options.getStore?.() ?? (await loadEngagementStore())
    const briefVerified = this.briefVerifiedRefs.get(mission.engagementId) ?? new Set<string>()
    const missing: string[] = []
    for (const ref of refs) {
      if (briefVerified.has(ref) || briefVerified.has(`finding:${ref}`)) continue
      const findingRef = ref.startsWith("finding:") ? ref.slice("finding:".length) : ref
      const finding = store?.getFinding(findingRef) ?? null
      if (finding) {
        const status = String(finding.status ?? "")
        const verification = record(finding.verificationResult)
        const proofStatus = text(verification.proofStatus)
        const passed = verification.passed === true || proofStatus === "reproduced"
        const authoritative = verification.authoritative !== false
        if (passed && authoritative && (status === "CONFIRMED" || status === "FINALIZED")) continue
        missing.push(ref)
        continue
      }
      // Otherwise treat the reference as an evidence package id and verify
      // its on-disk integrity/authenticity through the existing verifier.
      try {
        const verify =
          this.options.verifyPackage ?? (await import("../evidence/integrity")).verifyPackage
        const baseDir = this.options.baseEvidenceDir ?? (await import("../storage/paths")).StoragePaths.evidenceDir
        const report = await verify(baseDir, mission.engagementId, ref)
        if (report.valid && report.integrity === "verified") continue
        missing.push(ref)
      } catch {
        missing.push(ref)
      }
    }
    return {
      verified: missing.length === 0,
      missing,
      detail: missing.length === 0 ? "all evidence references verified" : `unverified evidence: ${missing.join(", ")}`,
    }
  }

  async checkAuthorization(mission: MissionRecord): Promise<MissionAuthorizationResult> {
    // The session binding authority validates free-flow engagements against the
    // Python engagement store (`lookupRunEngagement`), not the TS engagement DB.
    const { lookupRunEngagement } = await import("../engagement/run-context")
    const { targetsMatch } = await import("../engagement/session-binding")
    const record = lookupRunEngagement(mission.engagementId)
    if (!record.found) {
      return {
        authorized: false,
        reason: record.error
          ? `engagement lookup unavailable: ${record.error}`
          : `engagement ${mission.engagementId} no longer exists in the store (revoked or deleted)`,
      }
    }
    if (record.target && !targetsMatch(record.target, mission.target)) {
      return { authorized: false, reason: "engagement target no longer matches the mission target" }
    }
    const status = String(record.status ?? "").toLowerCase()
    if (status === "revoked" || status === "expired" || status === "failed") {
      return { authorized: false, reason: `engagement ${mission.engagementId} is ${record.status}` }
    }
    const scope = record.scope
    if (scope && scope.authorized === false) {
      return {
        authorized: false,
        reason: `engagement scope denies further work (${scope.source}${scope.error ? `: ${scope.error}` : ""})`,
      }
    }
    return { authorized: true }
  }

  async recordLearnings(input: MissionLearningInput): Promise<MissionLearningResult> {
    const verified = input.verifiedFindings.filter((item) => (item.evidenceRefs?.length ?? 0) > 0)
    const rejected = input.verifiedFindings
      .filter((item) => (item.evidenceRefs?.length ?? 0) === 0)
      .map((item) => ({ id: item.id, reason: "no persisted evidence reference — not promoted to knowledge" }))
    const submitter = this.options.specSubmitter ?? defaultSpecSubmitter
    let contributed = 0
    const failures: string[] = []
    for (const finding of verified) {
      const ok = await submitter({
        engagementId: input.mission.engagementId,
        phrase: `mission finding ${finding.id}${finding.title ? `: ${finding.title}` : ""}`,
        meaning: `Verified during mission ${input.mission.id}: ${finding.title ?? finding.id}. Evidence: ${(finding.evidenceRefs ?? []).join(", ")}`,
      }).catch(() => false)
      if (ok) contributed += 1
      else failures.push(finding.id)
    }
    const mission = input.mission
    return {
      specLearning: {
        available: true,
        verifiedSubmissions: contributed,
        rejected,
        failed: failures,
        note:
          contributed > 0
            ? "verified findings submitted through the existing SPEC remember CLI; cross-engagement promotion remains subject to the Incremental Intelligence gate"
            : "no new verified learning submitted this cycle",
      },
      incremental: mission.intelligence?.incrementalIntelligence,
      contributed,
      rejected,
    }
  }

  async listVerifiedEvidence(mission: MissionRecord): Promise<string[]> {
    const store = this.options.getStore?.() ?? (await loadEngagementStore())
    const fromStore = store
      ? store
          .getFindings(mission.engagementId)
          .filter((finding) => {
            const status = String(finding.status ?? "")
            const verification = record(finding.verificationResult)
            const proofStatus = text(verification.proofStatus)
            return (
              (verification.passed === true || proofStatus === "reproduced") &&
              verification.authoritative !== false &&
              (status === "CONFIRMED" || status === "FINALIZED")
            )
          })
          .map((finding) => `finding:${finding.id}`)
      : []
    const briefVerified = [...(this.briefVerifiedRefs.get(mission.engagementId) ?? [])]
    return Array.from(new Set([...fromStore, ...briefVerified]))
  }
}

async function loadEngagementStore(): Promise<import("../engagement/store").EngagementStore | undefined> {
  try {
    const { EngagementStore } = await import("../engagement/store")
    return new EngagementStore()
  } catch {
    return undefined
  }
}

async function defaultRegisteredTools(): Promise<string[]> {
  try {
    const { REGISTRY_TOOL_SPECS } = await import("../../tool/argus-tools.specs.generated")
    return REGISTRY_TOOL_SPECS.map((spec) => spec.id)
  } catch {
    return []
  }
}

async function defaultSpecSubmitter(input: {
  engagementId: string
  phrase: string
  meaning: string
}): Promise<boolean> {
  try {
    const { recordVerifiedSpecNote } = await import("../self-maintenance/knowledge")
    return await recordVerifiedSpecNote(input)
  } catch {
    return false
  }
}

/** Deterministic in-memory adapter used by behavioural tests. */
export class ScriptedMissionIntelligence implements MissionIntelligenceAdapter {
  state: MissionIntelligenceState = {
    sources: {},
    completion: { available: true, complete: false, status: "INCOMPLETE", gaps: [] },
    verification: { available: true, total: 0, verified: 0, unverified: 0, unverifiedFindings: [] },
    evaluation: { detected: false, reasons: [] },
  }
  verifiedEvidence = new Set<string>()
  authorized = true
  authorizationReason: string | undefined
  learnings: MissionLearningResult = {
    specLearning: { available: true, verifiedSubmissions: 0 },
    incremental: undefined,
    contributed: 0,
    rejected: [],
  }
  retrieved: MissionIntelligenceRequest[] = []
  onRetrieve?: (request: MissionIntelligenceRequest) => Promise<void> | void

  constructor(initial?: Partial<MissionIntelligenceState>) {
    if (initial) this.state = { ...this.state, ...initial }
  }

  async retrieve(request: MissionIntelligenceRequest): Promise<MissionIntelligenceState> {
    this.retrieved.push(request)
    if (this.onRetrieve) await this.onRetrieve(request)
    return {
      ...this.state,
      retrievedAt: Date.now(),
      sources: { ...defaultSources(this.state), ...this.state.sources },
    }
  }

  async verifyEvidence(_mission: MissionRecord, refs: string[]): Promise<MissionVerifyEvidenceResult> {
    const missing = refs.filter((ref) => !this.verifiedEvidence.has(ref))
    if (refs.length === 0) return { verified: false, missing: [], detail: "no evidence references supplied" }
    return {
      verified: missing.length === 0,
      missing,
      detail: missing.length === 0 ? "all evidence references verified" : `unverified evidence: ${missing.join(", ")}`,
    }
  }

  async checkAuthorization(_mission: MissionRecord): Promise<MissionAuthorizationResult> {
    return this.authorized ? { authorized: true } : { authorized: false, reason: this.authorizationReason ?? "authorization revoked" }
  }

  async recordLearnings(input: MissionLearningInput): Promise<MissionLearningResult> {
    const rejected = input.verifiedFindings
      .filter((item) => (item.evidenceRefs?.length ?? 0) === 0)
      .map((item) => ({ id: item.id, reason: "no persisted evidence reference — not promoted to knowledge" }))
    const contributed = input.verifiedFindings.filter((item) => (item.evidenceRefs?.length ?? 0) > 0).length
    this.learnings = {
      specLearning: {
        available: true,
        verifiedSubmissions: contributed,
        rejected,
        note: "scripted intelligence adapter for behavioural tests",
      },
      incremental: this.state.incrementalIntelligence,
      contributed,
      rejected,
    }
    return this.learnings
  }

  async listVerifiedEvidence(): Promise<string[]> {
    return [...this.verifiedEvidence]
  }
}

function defaultSources(state: MissionIntelligenceState): MissionIntelligenceState["sources"] {
  return {
    spec: state.specRecall ? { status: "connected" } : { status: "unavailable", detail: "no SPEC data in this cycle" },
    incremental_intelligence: state.incrementalIntelligence
      ? { status: "connected" }
      : { status: "unavailable", detail: "no Incremental Intelligence data in this cycle" },
    asset_graph: state.assetGraph ? { status: "connected" } : { status: "unavailable", detail: "asset graph unavailable" },
    investigation_graph: state.investigationGraph
      ? { status: "connected" }
      : { status: "unavailable", detail: "investigation graph unavailable" },
    verification: state.verification?.available ? { status: "connected" } : { status: "unavailable" },
    completion: state.completion?.available ? { status: "connected" } : { status: "unavailable" },
    skills: state.skills ? { status: "connected" } : { status: "not_configured" },
    capabilities: state.capabilities ? { status: "connected" } : { status: "not_configured" },
  }
}
