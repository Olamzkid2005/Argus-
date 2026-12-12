/**
 * Process identity for cross-process ownership checks.
 *
 * A pid is not an identity: the OS reuses numbers, so a crashed owner's pid can
 * belong to an unrelated process by the time recovery runs. Pairing the pid with
 * a platform start fingerprint makes the pair stable for the life of that
 * process, which is what lets one Argus decide whether another Argus is still
 * working or was killed.
 *
 * Extracted from the durable job journal so the session store and the job
 * journal share one implementation instead of two that can disagree.
 */

import { execFileSync } from "node:child_process"
import { readFileSync } from "node:fs"

/** Random per-process token. Not the pid: pids are reused, tokens are not. */
export const PROCESS_TOKEN = crypto.randomUUID()

/** This process's pid, recorded with every lease it claims. */
export const PROCESS_PID = process.pid

/**
 * This process's start fingerprint, computed once.
 *
 * `null` when the platform cannot report it. A stored null means "pid liveness
 * only" for that owner, which is the pre-existing behaviour.
 */
export const PROCESS_START: string | null = processStartFingerprint(process.pid) ?? null

/** Whether *pid* exists (EPERM counts: the process is there, we cannot signal it). */
export function pidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false
  try {
    process.kill(pid, 0)
    return true
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === "EPERM"
  }
}

/**
 * Platform start fingerprint for a pid.
 *
 * - Linux: `/proc/<pid>/stat` field 22 (starttime, clock ticks since boot).
 * - macOS: `ps -p <pid> -o lstart=` (second granularity).
 *
 * Returns undefined when the platform cannot report it.
 */
export function processStartFingerprint(pid: number): string | undefined {
  if (!Number.isInteger(pid) || pid <= 0) return undefined
  try {
    if (process.platform === "linux") {
      const stat = readFileSync(`/proc/${pid}/stat`, "utf8")
      const end = stat.lastIndexOf(")")
      const fields = stat
        .slice(end + 2)
        .trim()
        .split(/\s+/)
      const start = fields[19]
      return start === undefined ? undefined : `linux:${start}`
    }
    if (process.platform === "darwin") {
      const output = execFileSync("ps", ["-p", String(pid), "-o", "lstart="], {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "ignore"],
      }).trim()
      return output.length === 0 ? undefined : `darwin:${output}`
    }
  } catch {
    return undefined
  }
  return undefined
}

/**
 * Liveness that also rejects a reused pid.
 *
 * A missing stored fingerprint (legacy row) or an unreadable current one falls
 * back to pid liveness. The safe direction is leaving a possibly-live owner
 * untouched, never reclaiming it.
 */
export function processAlive(pid: number, start?: string | null): boolean {
  if (!pidAlive(pid)) return false
  if (start === undefined || start === null) return true
  const current = processStartFingerprint(pid)
  return current === undefined || current === start
}
