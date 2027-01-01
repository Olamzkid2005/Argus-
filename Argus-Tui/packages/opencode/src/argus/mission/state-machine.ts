/**
 * Mission lifecycle state machine.
 *
 * Every transition is explicit and validated. Terminal states
 * (COMPLETED, TIMED_OUT, STOPPED, FAILED) never return to RUNNING: a stopped or
 * expired mission is never revived by recovery or a resume command.
 */
import type { MissionRecord, MissionStatus } from "./types"

export const MISSION_STATUSES: MissionStatus[] = [
  "CREATED",
  "INITIALIZING",
  "RUNNING",
  "PAUSED",
  "RECOVERING",
  "BLOCKED",
  "COMPLETED",
  "TIMED_OUT",
  "STOPPED",
  "FAILED",
]

const TRANSITIONS: Record<MissionStatus, MissionStatus[]> = {
  CREATED: ["INITIALIZING", "STOPPED", "FAILED"],
  INITIALIZING: ["RUNNING", "BLOCKED", "STOPPED", "FAILED"],
  RUNNING: ["PAUSED", "RECOVERING", "BLOCKED", "COMPLETED", "TIMED_OUT", "STOPPED", "FAILED"],
  PAUSED: ["RUNNING", "STOPPED", "FAILED", "TIMED_OUT"],
  RECOVERING: ["RUNNING", "PAUSED", "BLOCKED", "STOPPED", "FAILED", "TIMED_OUT"],
  BLOCKED: ["RUNNING", "STOPPED", "FAILED", "TIMED_OUT"],
  COMPLETED: [],
  TIMED_OUT: [],
  STOPPED: [],
  FAILED: [],
}

export const TERMINAL_STATUSES: MissionStatus[] = ["COMPLETED", "TIMED_OUT", "STOPPED", "FAILED"]

export class InvalidMissionTransitionError extends Error {
  constructor(from: MissionStatus, to: MissionStatus) {
    super(`invalid mission transition: ${from} -> ${to}`)
    this.name = "InvalidMissionTransitionError"
  }
}

export function isTerminalStatus(status: MissionStatus): boolean {
  return TERMINAL_STATUSES.includes(status)
}

export function canTransition(from: MissionStatus, to: MissionStatus): boolean {
  if (from === to) return false
  return (TRANSITIONS[from] ?? []).includes(to)
}

/**
 * Apply a validated transition to a record. Mutates `record.status` only after
 * the transition is proven valid; throws otherwise so invalid transitions can
 * never silently corrupt durable state.
 */
export function transitionMission(
  record: Pick<MissionRecord, "status" | "statusReason">,
  to: MissionStatus,
  reason?: string,
): MissionStatus {
  if (!canTransition(record.status, to)) {
    throw new InvalidMissionTransitionError(record.status, to)
  }
  record.status = to
  if (reason !== undefined) record.statusReason = reason
  return to
}
