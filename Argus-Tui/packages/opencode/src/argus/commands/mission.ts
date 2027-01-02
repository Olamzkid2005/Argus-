/**
 * `/mission` command interface.
 *
 *   /mission                          Show mission help or current status
 *   /mission start <objective>        Validate Free-flow eligibility and start
 *   /mission status [id]              Live persisted state
 *   /mission pause                    Stop scheduling new mission work
 *   /mission resume                   Resume an eligible paused mission
 *   /mission stop                     Stop and persist the final state
 *   /mission steer <instruction>      Add user guidance without losing context
 *   /mission report [id]              Current or final mission report
 *
 * Free-flow eligibility is resolved from authoritative session metadata and
 * ARGUS_MODE; the command text alone never unlocks mission mode.
 *
 * An unbound Free-flow session can open its engagement from the first
 * `/mission start` prompt when the objective names a target. The opening goes
 * through the session-binding authority; eligibility is re-checked from the
 * resulting session metadata before the mission starts.
 */
import { extractFreeflowTarget } from "../investigation/freeflow"
import { checkMissionEligibility } from "../mission/eligibility"
import { getMissionRuntime, setMissionExecutor, setMissionNotify } from "../mission/host"
import { missionCycleExecutorFromPrompt } from "../mission/host"
import { MissionConflictError, MissionEligibilityError } from "../mission/runtime"
import type { MissionEligibility, MissionRecord } from "../mission/types"
import type { TuiCommandContext } from "../tui-commands"

export const MISSION_HELP = [
  "Mission mode — persistent, intelligence-driven continuation in Argus Free-flow sessions.",
  "",
  "Commands:",
  "  /mission                                  Show mission help or current status",
  "  /mission start <objective>                Start a persistent mission (Free-flow sessions only)",
  "  /mission status [mission-id]              Show live state, cycles, objectives, blockers, elapsed time",
  "  /mission pause                            Stop scheduling new mission work",
  "  /mission resume                           Resume an eligible paused mission",
  "  /mission stop                             Stop the mission and persist its final state",
  "  /mission steer <instruction>              Add guidance to the active mission without losing context",
  "  /mission report [mission-id]              Display the current or final mission report",
  "",
  "Eligibility: `/mission` is available only inside an Argus Free-flow session bound to an",
  "engagement (source=freeform). In an unbound session, `/mission start <objective>` opens a",
  "free-flow engagement when the objective names a target URL or host. It is rejected inside",
  "/assess and ordinary conversations without a target.",
].join("\n")

function usage(line: string): string {
  return `${line}\n\n${MISSION_HELP}`
}

async function resolveEligibility(context: TuiCommandContext | undefined, sessionId: string): Promise<MissionEligibility> {
  if (!context?.readSession) {
    return {
      eligible: false,
      kind: "mode",
      reason: "cannot verify Free-flow session eligibility: session metadata reader is unavailable",
    }
  }
  let metadata: Record<string, unknown> | undefined
  try {
    const session = await context.readSession()
    metadata = session?.metadata
  } catch (error) {
    return {
      eligible: false,
      kind: "malformed",
      reason: `cannot read session metadata: ${error instanceof Error ? error.message : String(error)}`,
    }
  }
  return checkMissionEligibility({ sessionId, argusMode: process.env.ARGUS_MODE, metadata })
}

function activeMissionFor(sessionId: string | undefined, runtime = getMissionRuntime()): MissionRecord | undefined {
  if (!sessionId) return undefined
  return runtime.store.activeForSession(sessionId) ?? runtime.store.latestForSession(sessionId)
}

function configureExecutorFromContext(context: TuiCommandContext | undefined): void {
  if (context?.runMissionCycle) setMissionExecutor(context.runMissionCycle)
  if (context?.notify) setMissionNotify(context.notify)
}

export async function missionCommand(args: string, context?: TuiCommandContext): Promise<string> {
  const runtime = getMissionRuntime()
  configureExecutorFromContext(context)
  const trimmed = String(args ?? "").trim()
  const tokens = trimmed.split(/\s+/)
  const action = (tokens[0] ?? "").toLowerCase()
  const rest = trimmed.slice(tokens[0]?.length ?? 0).trim()
  const sessionId = context?.sessionID

  if (!action || action === "help" || action === "--help") {
    const current = activeMissionFor(sessionId, runtime)
    if (!current) return MISSION_HELP
    return `${runtime.status(current.id).text}\n\n${MISSION_HELP}`
  }

  try {
    if (action === "start") {
      if (!rest) return usage("Usage: /mission start <objective>")
      if (!sessionId) {
        return "Mission rejected: no session is associated with this command. Start a Free-flow session bound to an engagement first."
      }
      let eligibility = await resolveEligibility(context, sessionId)
      if (!eligibility.eligible && eligibility.kind === "ordinary") {
        const target = extractFreeflowTarget(rest)
        if (target && context?.ensureEngagement) {
          try {
            await context.ensureEngagement(target)
          } catch (error) {
            const detail = error instanceof Error ? error.message : String(error)
            return `Mission rejected: could not open a free-flow engagement for target '${target}': ${detail}\nNo mode switch was performed; the session remains unchanged.`
          }
          eligibility = await resolveEligibility(context, sessionId)
        }
      }
      if (!eligibility.eligible) {
        const hint =
          eligibility.kind === "ordinary"
            ? "\nAdd a target URL or host to the objective so the engagement can be opened, for example: /mission start <objective> for https://<target>"
            : ""
        return `Mission rejected (${eligibility.kind}): ${eligibility.reason}\nNo mode switch was performed; the session remains unchanged.${hint}`
      }
      if (!runtime.hasExecutor()) {
        return "Mission rejected: no Free-flow execution host is configured for this session, so cycles cannot run."
      }
      const record = await runtime.start({
        sessionId: eligibility.sessionId,
        objective: rest,
        eligibility,
        autoRun: true,
      })
      if (record.status === "BLOCKED" || record.status === "FAILED") {
        return [
          `Mission ${record.id} could not start: ${record.statusReason ?? record.status}`,
          `  status: ${record.status}`,
          "No execution cycle was scheduled. Resolve the blocker or authorization issue before starting a mission.",
        ].join("\n")
      }
      return [
        `Mission ${record.id} started.`,
        `  objective: ${record.objective}`,
        `  session: ${record.sessionId}  engagement: ${record.engagementId}  target: ${record.target}`,
        `  status: ${record.status}`,
        `  objectives: ${record.objectives.length} initial objective(s)`,
        "Argus will continue autonomously across assistant turns. Use /mission status, /mission pause, /mission resume, /mission steer, /mission stop.",
      ].join("\n")
    }

    if (action === "status") {
      const target = rest || sessionId
      const record = rest
        ? (() => {
            const found = runtime.store.get(rest)
            return found && sessionId && found.sessionId === sessionId ? found : undefined
          })()
        : activeMissionFor(sessionId, runtime)
      if (!record) {
        return target
          ? `No mission found for ${target} in this session.`
          : "No mission in this session. Start one with /mission start <objective>."
      }
      return runtime.status(record.id).text
    }

    if (action === "pause") {
      const record = activeMissionFor(sessionId, runtime)
      if (!record) return "No mission in this session to pause."
      if (record.status !== "RUNNING" && record.status !== "RECOVERING") {
        return `Mission ${record.id} is ${record.status}; only a running mission can be paused.`
      }
      const paused = runtime.pause(record.id)
      return `Mission ${paused.id} paused. No new mission work will be scheduled until /mission resume.`
    }

    if (action === "resume") {
      const record = activeMissionFor(sessionId, runtime)
      if (!record) return "No mission in this session to resume."
      if (record.status !== "PAUSED") return `Mission ${record.id} is ${record.status}; only a paused mission can be resumed.`
      if (!sessionId) return "Mission resume requires the originating session."
      if (!runtime.hasExecutor()) {
        return "Mission resume rejected: no Free-flow execution host is configured for this session, so cycles cannot run."
      }
      const eligibility = await resolveEligibility(context, sessionId)
      if (!eligibility.eligible) {
        return `Mission resume rejected (${eligibility.kind}): ${eligibility.reason}`
      }
      const resumed = runtime.resume(record.id, { eligibility, autoRun: runtime.hasExecutor() })
      return `Mission ${resumed.id} resumed from persisted state at cycle ${resumed.cycles}.`
    }

    if (action === "steer") {
      if (!rest) return usage("Usage: /mission steer <instruction>")
      const record = activeMissionFor(sessionId, runtime)
      if (!record) return "No active mission in this session to steer."
      const steered = runtime.steer(record.id, rest)
      return `Steering recorded for mission ${steered.id}: "${rest}". Existing objectives, evidence and context were preserved.`
    }

    if (action === "stop") {
      const record = activeMissionFor(sessionId, runtime)
      if (!record) return "No mission in this session to stop."
      if (["COMPLETED", "TIMED_OUT", "STOPPED", "FAILED"].includes(record.status)) {
        return `Mission ${record.id} is already terminal (${record.status}).`
      }
      const stopped = runtime.stop(record.id, "stopped by user")
      return `Mission ${stopped.id} stopped. Final state persisted and the partial report was published to this session.`
    }

    if (action === "report") {
      const record = rest
        ? (() => {
            const found = runtime.store.get(rest)
            return found && sessionId && found.sessionId === sessionId ? found : undefined
          })()
        : activeMissionFor(sessionId, runtime)
      if (!record) return "No mission found in this session. Start one with /mission start <objective>."
      return runtime.report(record.id).text
    }

    return usage(`Unknown /mission subcommand '${action}'.`)
  } catch (error) {
    if (error instanceof MissionEligibilityError) {
      return `Mission rejected (${error.kind}): ${error.message}`
    }
    if (error instanceof MissionConflictError) {
      return `Mission rejected: ${error.message}. Use /mission status to inspect it; no second execution loop was created.`
    }
    return `Mission command failed: ${error instanceof Error ? error.message : String(error)}`
  }
}

export { missionCycleExecutorFromPrompt }
