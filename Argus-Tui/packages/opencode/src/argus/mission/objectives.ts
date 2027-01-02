/**
 * Mission objective model.
 *
 * Objectives are durable, traceable records with stable ids and parent links.
 * Completion is verification-gated: an objective may only be COMPLETED when
 * independent verification succeeded and it references at least one persisted
 * evidence item. BLOCKED, FAILED and UNTESTED are never silently promoted.
 */
import type { MissionObjective, MissionRecord, ObjectiveStatus } from "./types"

export class ObjectiveError extends Error {
  constructor(message: string) {
    super(message)
    this.name = "ObjectiveError"
  }
}

function nextObjectiveId(record: MissionRecord): string {
  const count = record.objectives.length + 1
  return `OBJ-${String(count).padStart(3, "0")}`
}

export class ObjectiveLimitError extends ObjectiveError {}

export function createRootObjective(record: MissionRecord, now: number): MissionObjective {
  const objective: MissionObjective = {
    id: nextObjectiveId(record),
    description: `Satisfy the mission objective: ${record.objective}`,
    required: true,
    status: "PENDING",
    priority: 100,
    createdBy: "user",
    reason: "original user objective",
    scope: "in_scope",
    intelligenceRefs: [],
    taskIds: [],
    evidenceRefs: [],
    verification: { verified: false },
    createdAt: now,
    updatedAt: now,
  }
  record.objectives.push(objective)
  return objective
}

export function addObjective(
  record: MissionRecord,
  input: {
    description: string
    parentId?: string
    required?: boolean
    priority?: number
    createdBy?: MissionObjective["createdBy"]
    reason: string
    scope?: "in_scope" | "out_of_scope"
    intelligenceRefs?: string[]
  },
  now: number,
  maxObjectives: number,
): MissionObjective {
  const description = input.description.trim()
  if (!description) throw new ObjectiveError("objective description is required")
  if (!input.reason || !input.reason.trim()) {
    throw new ObjectiveError("generated objectives require a reason and source")
  }
  if (record.objectives.length >= maxObjectives) {
    throw new ObjectiveLimitError(`objective limit reached (${maxObjectives})`)
  }
  if (input.parentId) {
    const parent = record.objectives.find((item) => item.id === input.parentId)
    if (!parent) throw new ObjectiveError(`parent objective ${input.parentId} does not exist`)
    if (parent.scope === "out_of_scope") {
      throw new ObjectiveError("out-of-scope objectives may not be expanded")
    }
  }
  const objective: MissionObjective = {
    id: nextObjectiveId(record),
    description,
    parentId: input.parentId,
    required: input.required ?? true,
    status: "PENDING",
    priority: input.priority ?? 50,
    createdBy: input.createdBy ?? "planner",
    reason: input.reason,
    scope: input.scope ?? "in_scope",
    intelligenceRefs: input.intelligenceRefs ?? [],
    taskIds: [],
    evidenceRefs: [],
    verification: { verified: false },
    createdAt: now,
    updatedAt: now,
  }
  record.objectives.push(objective)
  return objective
}

/**
 * Record a discovery outside the authorized engagement scope. It is retained
 * for the report but never converted into an investigable objective.
 */
export function recordOutOfScope(record: MissionRecord, ref: string, summary: string, cycle: number, now: number): void {
  if (record.outOfScope.some((item) => item.ref === ref)) return
  record.outOfScope.push({ ref, summary, recordedAt: now, cycle })
  if (record.outOfScope.length > 100) record.outOfScope = record.outOfScope.slice(-100)
}

export function setObjectiveStatus(
  objective: MissionObjective,
  status: ObjectiveStatus,
  now: number,
  detail?: { blocker?: string; evidenceRefs?: string[] },
): void {
  if (status === "COMPLETED") {
    if (!objective.verification.verified) {
      throw new ObjectiveError(
        `objective ${objective.id} cannot be completed without independent verification`,
      )
    }
    if (objective.evidenceRefs.length === 0 && (detail?.evidenceRefs?.length ?? 0) === 0) {
      throw new ObjectiveError(`objective ${objective.id} cannot be completed without persisted evidence`)
    }
  }
  if (detail?.evidenceRefs?.length) {
    for (const ref of detail.evidenceRefs) {
      if (!objective.evidenceRefs.includes(ref)) objective.evidenceRefs.push(ref)
    }
  }
  objective.status = status
  objective.updatedAt = now
  if (detail?.blocker !== undefined) objective.blocker = detail.blocker
  if (status === "BLOCKED" || status === "FAILED") objective.verification.verified = false
}

/**
 * Apply an independent verification outcome. Only `verified: true` with at
 * least one persisted evidence reference completes the objective.
 */
export function applyObjectiveVerification(
  record: MissionRecord,
  objectiveId: string,
  outcome: { verified: boolean; verifier?: string; evidenceRefs?: string[]; detail?: string },
  now: number,
): MissionObjective {
  const objective = record.objectives.find((item) => item.id === objectiveId)
  if (!objective) throw new ObjectiveError(`objective ${objectiveId} does not exist`)
  objective.verification = {
    verified: outcome.verified,
    verifier: outcome.verifier,
    checkedAt: now,
    detail: outcome.detail,
  }
  objective.updatedAt = now
  if (outcome.evidenceRefs?.length) {
    for (const ref of outcome.evidenceRefs) {
      if (!objective.evidenceRefs.includes(ref)) objective.evidenceRefs.push(ref)
      if (!record.evidenceRefs.includes(ref)) record.evidenceRefs.push(ref)
    }
  }
  if (outcome.verified && objective.evidenceRefs.length > 0) {
    objective.status = "COMPLETED"
    objective.blocker = undefined
  } else if (!outcome.verified && objective.status === "COMPLETED") {
    // Contradictory evidence invalidates an earlier conclusion.
    objective.status = "IN_PROGRESS"
    record.events.push({
      at: now,
      kind: "objective.reopened",
      detail: `objective ${objective.id} reopened: ${outcome.detail ?? "verification no longer holds"}`,
    })
  }
  return objective
}

/** Reopen a completed objective when new evidence contradicts it. */
export function reopenObjective(record: MissionRecord, objectiveId: string, reason: string, now: number): boolean {
  const objective = record.objectives.find((item) => item.id === objectiveId)
  if (!objective) return false
  if (objective.status !== "COMPLETED") return false
  objective.status = "IN_PROGRESS"
  objective.verification = { verified: false, checkedAt: now, detail: reason }
  objective.updatedAt = now
  record.events.push({ at: now, kind: "objective.reopened", detail: `objective ${objectiveId}: ${reason}` })
  return true
}

export function supersedeObjective(record: MissionRecord, objectiveId: string, supersededBy: string, now: number): boolean {
  const objective = record.objectives.find((item) => item.id === objectiveId)
  if (!objective || objective.status === "COMPLETED") return false
  objective.status = "FAILED"
  objective.supersededBy = supersededBy
  objective.updatedAt = now
  record.events.push({
    at: now,
    kind: "objective.superseded",
    detail: `objective ${objectiveId} superseded by ${supersededBy}`,
  })
  return true
}

export function objectiveCounts(record: MissionRecord): {
  total: number
  required: number
  completed: number
  requiredCompleted: number
  incomplete: MissionObjective[]
} {
  const required = record.objectives.filter((item) => item.required && item.scope === "in_scope")
  const completed = record.objectives.filter((item) => item.status === "COMPLETED")
  const requiredCompleted = required.filter((item) => item.status === "COMPLETED")
  return {
    total: record.objectives.length,
    required: required.length,
    completed: completed.length,
    requiredCompleted: requiredCompleted.length,
    incomplete: record.objectives.filter((item) => item.status !== "COMPLETED"),
  }
}

/** True only when every required, in-scope objective is completed. */
export function allRequiredObjectivesComplete(record: MissionRecord): boolean {
  const required = record.objectives.filter((item) => item.required && item.scope === "in_scope")
  return required.length > 0 && required.every((item) => item.status === "COMPLETED")
}

/** Create objectives from the current intelligence snapshot (bounded). */
export function seedObjectivesFromIntelligence(
  record: MissionRecord,
  snapshot: {
    unverifiedFindings?: Array<{ id: string; title?: string; reason?: string }>
    outstandingObjectives?: Array<{ id?: string; description?: string; status?: string }>
    hypotheses?: Array<{ description?: string; question?: string }>
  },
  now: number,
  maxObjectives: number,
): MissionObjective[] {
  const created: MissionObjective[] = []
  const root = record.objectives.find((item) => item.parentId === undefined) ?? record.objectives[0]
  const seen = new Set(record.objectives.map((item) => item.description.toLowerCase()))

  const tryAdd = (input: Parameters<typeof addObjective>[1], priority: number) => {
    if (record.objectives.length >= maxObjectives) return
    if (seen.has(input.description.toLowerCase())) return
    if (input.parentId && !record.objectives.some((item) => item.id === input.parentId)) return
    try {
      const objective = addObjective(record, { ...input, priority }, now, maxObjectives)
      seen.add(input.description.toLowerCase())
      created.push(objective)
    } catch {
      // Limit or validation refusal is recorded by the caller; never expand
      // objectives past the configured bound.
    }
  }

  for (const finding of (snapshot.unverifiedFindings ?? []).slice(0, 6)) {
    tryAdd(
      {
        description: `Verify finding ${finding.id}${finding.title ? `: ${finding.title}` : ""}`,
        parentId: root?.id,
        required: true,
        createdBy: "intelligence",
        reason: finding.reason ?? "unverified finding requires independent verification",
        intelligenceRefs: [finding.id],
      },
      80,
    )
  }

  for (const item of (snapshot.outstandingObjectives ?? []).slice(0, 6)) {
    const description = (item.description ?? "").trim()
    if (!description) continue
    tryAdd(
      {
        description: `Resolve engagement objective: ${description}`,
        parentId: root?.id,
        required: false,
        createdBy: "intelligence",
        reason: `existing engagement objective ledger status=${item.status ?? "pending"}`,
        intelligenceRefs: item.id ? [item.id] : [],
      },
      40,
    )
  }

  for (const hypothesis of (snapshot.hypotheses ?? []).slice(0, 4)) {
    const description = (hypothesis.description ?? hypothesis.question ?? "").trim()
    if (!description) continue
    tryAdd(
      {
        description: `Test hypothesis: ${description}`,
        parentId: root?.id,
        required: false,
        createdBy: "intelligence",
        reason: "investigation graph hypothesis",
      },
      30,
    )
  }

  return created
}
