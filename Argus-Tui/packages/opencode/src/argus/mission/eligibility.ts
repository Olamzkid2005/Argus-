/**
 * Free-flow eligibility gate for `/mission`.
 *
 * `/mission` is available exclusively inside an eligible Argus Free-flow
 * conversation. Eligibility is derived from authoritative runtime/session
 * state — ARGUS_MODE and the validated engagement binding in session metadata —
 * never from the command text or a user-supplied flag. `/assess` sessions and
 * ordinary OpenCode conversations are rejected with an explicit reason and are
 * never silently converted.
 */
import { readEngagementBinding, type EngagementBinding } from "../engagement/session-binding"
import type { MissionEligibility } from "./types"

export interface MissionEligibilityInput {
  sessionId: string
  argusMode: boolean | string | undefined
  metadata: Record<string, unknown> | undefined
}

export function checkMissionEligibility(input: MissionEligibilityInput): MissionEligibility {
  const sessionId = String(input.sessionId ?? "").trim()
  if (!sessionId) {
    return { eligible: false, kind: "ordinary", reason: "no session is associated with this command" }
  }
  const mode = typeof input.argusMode === "string" ? input.argusMode === "1" : input.argusMode === true
  if (!mode) {
    return {
      eligible: false,
      kind: "mode",
      reason: "/mission is only available in Argus Free-flow sessions (ARGUS_MODE=1).",
    }
  }
  let binding: EngagementBinding | undefined
  try {
    binding = readEngagementBinding(input.metadata)
  } catch (error) {
    return {
      eligible: false,
      kind: "malformed",
      reason: `session engagement binding is invalid: ${(error as Error).message}`,
    }
  }
  if (!binding) {
    return {
      eligible: false,
      kind: "ordinary",
      reason:
        "this conversation is not an Argus Free-flow engagement session. `/mission` does not convert an ordinary OpenCode conversation.",
    }
  }
  if (binding.source === "assess") {
    return {
      eligible: false,
      kind: "assess",
      reason: "this session belongs to a `/assess` engagement. `/mission` is not available in `/assess` conversations.",
    }
  }
  if (binding.source !== "freeform") {
    return {
      eligible: false,
      kind: "unbound",
      reason: `session engagement binding source '${binding.source}' is not a Free-flow conversation.`,
    }
  }
  return {
    eligible: true,
    sessionId,
    engagementId: binding.engagementId,
    target: binding.target,
  }
}
