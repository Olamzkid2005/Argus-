/**
 * Skill activation records (Milestone 6).
 *
 * Two records are kept because the two skill mechanisms are distinct:
 *   - session metadata (`argus.skillActivations`) records every explicit load,
 *     whether the document came from OpenCode's filesystem skills or the Argus
 *     Skill Intelligence library;
 *   - library loads in an engagement-bound session also write the existing
 *     `skill_invocations` receipt through the Python supervision bridge, so
 *     the engagement history has a durable activation row.
 *
 * This module lives outside `src/argus/skills` on purpose: the skill subsystem
 * stays inert (no process execution); the bridge belongs to the engagement
 * integration layer.
 */

import { execFile } from "node:child_process"
import { join } from "node:path"
import { Effect } from "effect"
import type { SessionID } from "@/session/schema"
import { buildIntelligenceEnv, resolveIntelligencePython } from "../../tool/argus-intelligence"
import { PROJECT_ROOT } from "../shared/path"
import {
  resolveSessionBinding,
  type SessionBindingStore,
} from "./session-binding"

export const SKILL_ACTIVATION_METADATA_KEY = "argus.skillActivations"
export const MAX_SKILL_ACTIVATIONS = 50

export interface SkillActivationRecord {
  id: string
  name: string
  source: "library" | "filesystem"
  role: string
  libraryVersion?: string
  contentHash?: string
  reason?: string
  truncated?: boolean
  chars?: number
  at: number
  sessionID: string
}

export function readSkillActivations(metadata: unknown): SkillActivationRecord[] {
  if (!metadata || typeof metadata !== "object" || Array.isArray(metadata)) return []
  const raw = (metadata as Record<string, unknown>)[SKILL_ACTIVATION_METADATA_KEY]
  if (!Array.isArray(raw)) return []
  const records: SkillActivationRecord[] = []
  for (const item of raw) {
    if (!item || typeof item !== "object" || Array.isArray(item)) continue
    const row = item as Record<string, unknown>
    const id = typeof row.id === "string" ? row.id.trim() : ""
    if (!id) continue
    records.push({
      id,
      name: typeof row.name === "string" ? row.name : id,
      source: row.source === "filesystem" ? "filesystem" : "library",
      role: typeof row.role === "string" ? row.role : "",
      libraryVersion: typeof row.libraryVersion === "string" ? row.libraryVersion : undefined,
      contentHash: typeof row.contentHash === "string" ? row.contentHash : undefined,
      reason: typeof row.reason === "string" ? row.reason : undefined,
      truncated: typeof row.truncated === "boolean" ? row.truncated : undefined,
      chars: typeof row.chars === "number" && Number.isFinite(row.chars) ? row.chars : undefined,
      at: typeof row.at === "number" && Number.isFinite(row.at) ? row.at : 0,
      sessionID: typeof row.sessionID === "string" ? row.sessionID : "",
    })
  }
  return records
}

export function appendSkillActivation(
  sessions: SessionBindingStore,
  sessionID: SessionID,
  record: SkillActivationRecord,
): Effect.Effect<void, unknown> {
  return Effect.gen(function* () {
    const session = yield* sessions.get(sessionID)
    const existing = readSkillActivations(session.metadata)
    const next = [...existing, record].slice(-MAX_SKILL_ACTIVATIONS)
    yield* sessions.setMetadata({
      sessionID,
      metadata: {
        ...(session.metadata ?? {}),
        [SKILL_ACTIVATION_METADATA_KEY]: next,
      },
    })
  })
}

export interface SkillActivationOutcome {
  sessionActivationRecorded: boolean
  sessionActivationError?: string
  engagementReceipt: "recorded" | "not_applicable" | "failed"
  receiptId?: string
  engagementId?: string
  engagementError?: string
}

export interface EngagementSkillActivationInput {
  engagementId: string
  skillId: string
  sessionId: string
  role: string
  phase: string
  reason: string
}

export interface EngagementSkillReceipt {
  recorded: boolean
  receiptId?: string
  error?: string
}

/**
 * Record the explicit library load in the existing `skill_invocations` table
 * via the Python supervision bridge. Resolves (never rejects) with a structured
 * failure so the caller can surface it instead of claiming success.
 */
export function recordEngagementSkillActivation(
  input: EngagementSkillActivationInput,
  options?: { env?: Record<string, string>; workers?: string; timeoutMs?: number },
): Promise<EngagementSkillReceipt> {
  const workers = options?.workers ?? join(PROJECT_ROOT, "argus-workers")
  const env = options?.env ?? buildIntelligenceEnv(process.env, workers)
  const engagementId = input.engagementId.trim()
  if (!engagementId) return Promise.resolve({ recorded: false, error: "no engagement id" })
  env.ARGUS_ENGAGEMENT_ID = engagementId
  const script = join(workers, "tools", "investigation_supervision.py")
  const payload = {
    engagement_id: engagementId,
    skill_id: input.skillId,
    task_id: input.sessionId,
    role: input.role,
    reason: input.reason,
    phase: input.phase || "recon",
    domain: "",
    dedupe: false,
  }
  return new Promise((resolve) => {
    const child = execFile(
      resolveIntelligencePython(env, workers),
      [script, "skill-activate", "--json"],
      {
        cwd: workers,
        env,
        encoding: "utf-8",
        timeout: options?.timeoutMs ?? 20_000,
        maxBuffer: 4 * 1024 * 1024,
      },
      (error, stdout, stderr) => {
        const out = typeof stdout === "string" ? stdout : String(stdout ?? "")
        try {
          const parsed = JSON.parse(out.trim()) as Record<string, unknown>
          if (parsed && typeof parsed === "object") {
            if (typeof parsed.error === "string" && parsed.error) {
              resolve({ recorded: false, error: parsed.error.slice(0, 300) })
              return
            }
            if (parsed.loaded === false) {
              resolve({
                recorded: false,
                error: String(parsed.reason || "skill activation did not load the document").slice(0, 300),
              })
              return
            }
            resolve({
              recorded: true,
              receiptId: String(parsed.receipt_id || parsed.id || ""),
            })
            return
          }
        } catch {
          // fall through to structured failure below
        }
        const detail = [
          error ? error.message : "skill activation bridge returned no JSON",
          typeof stderr === "string" && stderr.trim() ? stderr.trim().slice(0, 300) : "",
        ]
          .filter(Boolean)
          .join(": ")
        resolve({ recorded: false, error: detail.slice(0, 300) || "skill activation failed" })
      },
    )
    child.stdin?.end(JSON.stringify(payload))
  })
}

/**
 * Persist a skill activation to the session metadata and, for library skills
 * in an engagement-bound session, the engagement receipt table.
 */
export function recordSkillActivation(
  input: {
    sessions?: SessionBindingStore
    sessionID: SessionID
    activation: SkillActivationRecord
    phase: string
    reason: string
    env?: Record<string, string>
  },
): Effect.Effect<SkillActivationOutcome> {
  return Effect.gen(function* () {
    const outcome: SkillActivationOutcome = {
      sessionActivationRecorded: false,
      engagementReceipt: "not_applicable",
    }
    if (!input.sessions) return outcome
    const appendResult = yield* appendSkillActivation(input.sessions, input.sessionID, input.activation).pipe(
      Effect.map(() => ({ ok: true as const })),
      Effect.catch((error: unknown) =>
        Effect.succeed({
          ok: false as const,
          error: error instanceof Error ? error.message : String(error),
        }),
      ),
    )
    if (appendResult.ok) outcome.sessionActivationRecorded = true
    else outcome.sessionActivationError = appendResult.error
    if (input.activation.source !== "library") return outcome

    const bindingResult = yield* resolveSessionBinding(input.sessions, input.sessionID).pipe(
      Effect.map((binding) => ({ ok: true as const, binding })),
      Effect.catch((error: unknown) =>
        Effect.succeed({
          ok: false as const,
          error: error instanceof Error ? error.message : String(error),
        }),
      ),
    )
    if (!bindingResult.ok) {
      outcome.engagementReceipt = "failed"
      outcome.engagementError = bindingResult.error
      return outcome
    }
    const binding = bindingResult.binding
    if (!binding) return outcome
    outcome.engagementId = binding.engagementId
    const receipt = yield* Effect.promise(() =>
      recordEngagementSkillActivation(
        {
          engagementId: binding.engagementId,
          skillId: input.activation.id,
          sessionId: String(input.sessionID),
          role: input.activation.role,
          phase: input.phase,
          reason: input.reason,
        },
        { env: input.env },
      ),
    )
    if (receipt.recorded) {
      outcome.engagementReceipt = "recorded"
      outcome.receiptId = receipt.receiptId
    } else {
      outcome.engagementReceipt = "failed"
      outcome.engagementError = receipt.error
    }
    return outcome
  })
}
