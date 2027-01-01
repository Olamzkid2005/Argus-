/**
 * Durable mission store.
 *
 * Mission records are persisted as atomic JSON files under
 * `<StoragePaths.basePath>/missions/`, with an append-only event ledger
 * (`<id>.events.jsonl`) for auditability. Execution ownership is a durable
 * file lease created exclusively with `wx`, so two workers (or two recovered
 * processes) cannot own the same mission.
 */
import { closeSync, existsSync, mkdirSync, openSync, readFileSync, readdirSync, renameSync, unlinkSync, writeSync } from "node:fs"
import { join } from "node:path"
import { hostname } from "node:os"
import { randomUUID } from "node:crypto"
import { StoragePaths } from "../storage/paths"
import type { MissionEvent, MissionRecord, MissionStatus } from "./types"

export interface MissionClock {
  now(): number
  sleep(ms: number, signal?: AbortSignal): Promise<void>
}

export const systemClock: MissionClock = {
  now: () => Date.now(),
  sleep: (ms, signal) =>
    new Promise((resolve) => {
      if (ms <= 0 || signal?.aborted) {
        resolve()
        return
      }
      const timer = setTimeout(done, ms)
      signal?.addEventListener("abort", onAbort, { once: true })
      function done() {
        signal?.removeEventListener("abort", onAbort)
        resolve()
      }
      function onAbort() {
        clearTimeout(timer)
        resolve()
      }
    }),
}

export interface MissionLease {
  missionId: string
  holder: string
  pid: number
  host: string
  acquiredAt: number
  expiresAt: number
}

export interface MissionStoreOptions {
  baseDir?: string
  clock?: MissionClock
}

export class MissionStore {
  readonly baseDir: string
  private clock: MissionClock
  private sequence = 0

  constructor(options: MissionStoreOptions = {}) {
    this.baseDir = options.baseDir ?? join(StoragePaths.basePath, "missions")
    this.clock = options.clock ?? systemClock
    mkdirSync(this.baseDir, { recursive: true })
  }

  missionPath(id: string): string {
    return join(this.baseDir, `${id}.json`)
  }

  leasePath(id: string): string {
    return join(this.baseDir, `${id}.lease.json`)
  }

  eventLedgerPath(id: string): string {
    return join(this.baseDir, `${id}.events.jsonl`)
  }

  newMissionId(): string {
    this.sequence += 1
    return `MSN-${this.clock.now().toString(36)}-${this.sequence.toString(36)}-${randomUUID().slice(0, 8)}`
  }

  save(record: MissionRecord): void {
    record.updatedAt = this.clock.now()
    const path = this.missionPath(record.id)
    const tmp = `${path}.${randomUUID().slice(0, 8)}.tmp`
    writeSyncSafe(tmp, JSON.stringify(record, null, 2))
    renameSync(tmp, path)
  }

  get(id: string): MissionRecord | undefined {
    const path = this.missionPath(id)
    if (!existsSync(path)) return undefined
    try {
      return JSON.parse(readFileSync(path, "utf-8")) as MissionRecord
    } catch {
      return undefined
    }
  }

  list(): MissionRecord[] {
    const files = readdirSync(this.baseDir).filter((name) => name.endsWith(".json") && !name.endsWith(".lease.json"))
    const records: MissionRecord[] = []
    for (const file of files) {
      try {
        const parsed = JSON.parse(readFileSync(join(this.baseDir, file), "utf-8")) as MissionRecord
        if (parsed && typeof parsed.id === "string") records.push(parsed)
      } catch {
        // A corrupt record must not break listing; it is reported by status
        // recovery instead of crashing the TUI.
      }
    }
    return records.sort((a, b) => b.createdAt - a.createdAt)
  }

  appendEvent(record: MissionRecord, event: MissionEvent): void {
    record.events.push(event)
    if (record.events.length > 200) record.events = record.events.slice(-200)
    try {
      const line = `${JSON.stringify({ missionId: record.id, ...event })}\n`
      const fd = openSync(this.eventLedgerPath(record.id), "a")
      writeSync(fd, line)
      closeSync(fd)
    } catch {
      // The in-record event remains authoritative for the active process.
    }
  }

  /** Missions for a session that are still eligible for execution. */
  activeForSession(sessionId: string): MissionRecord | undefined {
    return this.list().find(
      (record) =>
        record.sessionId === sessionId &&
        !["COMPLETED", "TIMED_OUT", "STOPPED", "FAILED"].includes(record.status),
    )
  }

  latestForSession(sessionId: string): MissionRecord | undefined {
    return this.list().find((record) => record.sessionId === sessionId)
  }

  /** Missions that an application restart may attempt to recover. */
  recoverable(): MissionRecord[] {
    const eligible: MissionStatus[] = ["INITIALIZING", "RUNNING", "RECOVERING", "PAUSED"]
    return this.list().filter((record) => eligible.includes(record.status))
  }

  readLease(id: string): MissionLease | undefined {
    const path = this.leasePath(id)
    if (!existsSync(path)) return undefined
    try {
      return JSON.parse(readFileSync(path, "utf-8")) as MissionLease
    } catch {
      return undefined
    }
  }

  /**
   * Acquire exclusive execution ownership for a mission.
   *
   * Uses exclusive file creation (`wx`) so only one worker can hold the lease.
   * An expired lease (past its TTL) may be replaced; a live lease owned by a
   * different holder is never stolen.
   */
  acquireLease(id: string, holder: string, ttlMs: number): { acquired: boolean; lease?: MissionLease; heldBy?: string } {
    const path = this.leasePath(id)
    const now = this.clock.now()
    const lease: MissionLease = {
      missionId: id,
      holder,
      pid: process.pid,
      host: hostname(),
      acquiredAt: now,
      expiresAt: now + ttlMs,
    }
    try {
      const fd = openSync(path, "wx", 0o600)
      writeSync(fd, JSON.stringify(lease))
      closeSync(fd)
      return { acquired: true, lease }
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code
      if (code !== "EEXIST") return { acquired: false }
    }
    const existing = this.readLease(id)
    if (!existing) {
      // Lease file disappeared between the exclusive create and the read.
      try {
        const fd = openSync(path, "wx", 0o600)
        writeSync(fd, JSON.stringify(lease))
        closeSync(fd)
        return { acquired: true, lease }
      } catch {
        return { acquired: false }
      }
    }
    if (existing.holder === holder) {
      return { acquired: true, lease: { ...existing, expiresAt: now + ttlMs } }
    }
    if (existing.expiresAt > now) {
      // A lease held by a dead process on this host is stale even before its TTL
      // expires: the crashed worker can never refresh or release it.
      if (existing.host === lease.host && !isProcessAlive(existing.pid)) {
        writeSyncSafe(path, JSON.stringify(lease))
        return { acquired: true, lease }
      }
      return { acquired: false, heldBy: existing.holder }
    }
    // Expired lease: replace atomically. A stale worker's later refresh will
    // see a different holder and stop.
    writeSyncSafe(path, JSON.stringify(lease))
    return { acquired: true, lease }
  }

  refreshLease(id: string, holder: string, ttlMs: number): boolean {
    const existing = this.readLease(id)
    if (!existing || existing.holder !== holder) return false
    writeSyncSafe(this.leasePath(id), JSON.stringify({ ...existing, expiresAt: this.clock.now() + ttlMs }))
    return true
  }

  releaseLease(id: string, holder: string): boolean {
    const existing = this.readLease(id)
    if (!existing) return true
    if (existing.holder !== holder) return false
    try {
      unlinkSync(this.leasePath(id))
      return true
    } catch {
      return false
    }
  }

  leaseIsLive(id: string): boolean {
    const lease = this.readLease(id)
    return Boolean(lease && lease.expiresAt > this.clock.now())
  }
}

function isProcessAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false
  try {
    process.kill(pid, 0)
    return true
  } catch (error) {
    return (error as NodeJS.ErrnoException).code !== "ESRCH"
  }
}

function writeSyncSafe(path: string, content: string): void {
  const fd = openSync(path, "w", 0o600)
  writeSync(fd, content)
  closeSync(fd)
}
