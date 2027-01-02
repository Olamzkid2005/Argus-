/**
 * Durable mission store.
 *
 * Mission records are persisted as atomic JSON files under
 * `<StoragePaths.basePath>/missions/`, with an append-only event ledger
 * (`<id>.events.jsonl`) for auditability. Execution ownership is a durable
 * file lease created exclusively with `wx`, so two workers (or two recovered
 * processes) cannot own the same mission.
 */
import { closeSync, existsSync, mkdirSync, openSync, readFileSync, readdirSync, renameSync, rmSync, statSync, unlinkSync, writeSync } from "node:fs"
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
    if (!isValidMissionId(record.id)) throw new Error(`invalid mission id '${record.id}'`)
    record.updatedAt = this.clock.now()
    if (record.events.length > 200) record.events = record.events.slice(-200)
    writeAtomic(this.missionPath(record.id), JSON.stringify(record, null, 2))
  }

  get(id: string): MissionRecord | undefined {
    if (!isValidMissionId(id)) return undefined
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
        // The filename and record id must agree; a tampered record whose id
        // points elsewhere is ignored instead of driving path construction.
        if (parsed && typeof parsed.id === "string" && parsed.id === file.slice(0, -5) && isValidMissionId(parsed.id)) {
          records.push(parsed)
        }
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
    if (!isValidMissionId(record.id)) return
    let fd: number | undefined
    try {
      const line = `${JSON.stringify({ missionId: record.id, ...event })}\n`
      fd = openSync(this.eventLedgerPath(record.id), "a")
      writeSync(fd, line)
    } catch {
      // The in-record event remains authoritative for the active process.
    } finally {
      if (fd !== undefined) {
        try {
          closeSync(fd)
        } catch {
          // best effort close
        }
      }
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
    if (!isValidMissionId(id)) return undefined
    const path = this.leasePath(id)
    if (!existsSync(path)) return undefined
    try {
      return JSON.parse(readFileSync(path, "utf-8")) as MissionLease
    } catch {
      return undefined
    }
  }

  /**
   * Atomic lease mutual exclusion across processes. A short-lived lock
   * directory serializes read-modify-write of the lease file, so two workers
   * can never both observe the same expired lease and both acquire it, and a
   * stale holder cannot overwrite a newer holder's refresh.
   */
  private withLeaseLock<T>(id: string, fallback: T, fn: () => T): T {
    if (!isValidMissionId(id)) return fallback
    const lockPath = `${this.leasePath(id)}.lock`
    try {
      acquireLockDir(lockPath)
    } catch {
      return fallback
    }
    try {
      return fn()
    } finally {
      try {
        rmSync(lockPath, { recursive: true, force: true })
      } catch {
        // best effort unlock
      }
    }
  }

  /**
   * Acquire exclusive execution ownership for a mission.
   *
   * The read-decide-write happens under one cross-process lock. An expired
   * lease, or a lease held by a dead process on this host, may be replaced; a
   * live lease owned by a different holder is never stolen.
   */
  acquireLease(id: string, holder: string, ttlMs: number): { acquired: boolean; lease?: MissionLease; heldBy?: string } {
    return this.withLeaseLock(id, { acquired: false } as { acquired: boolean; lease?: MissionLease; heldBy?: string }, (): { acquired: boolean; lease?: MissionLease; heldBy?: string } => {
      const now = this.clock.now()
      const lease: MissionLease = {
        missionId: id,
        holder,
        pid: process.pid,
        host: hostname(),
        acquiredAt: now,
        expiresAt: now + ttlMs,
      }
      const existing = this.readLease(id)
      if (!existing) {
        writeAtomic(this.leasePath(id), JSON.stringify(lease))
        return { acquired: true, lease }
      }
      if (existing.holder === holder) {
        const renewed = { ...existing, expiresAt: now + ttlMs }
        writeAtomic(this.leasePath(id), JSON.stringify(renewed))
        return { acquired: true, lease: renewed }
      }
      if (existing.expiresAt > now) {
        if (existing.host === lease.host && !isProcessAlive(existing.pid)) {
          writeAtomic(this.leasePath(id), JSON.stringify(lease))
          return { acquired: true, lease }
        }
        return { acquired: false, heldBy: existing.holder }
      }
      writeAtomic(this.leasePath(id), JSON.stringify(lease))
      return { acquired: true, lease }
    })
  }

  refreshLease(id: string, holder: string, ttlMs: number): boolean {
    return this.withLeaseLock(id, false, () => {
      const existing = this.readLease(id)
      if (!existing || existing.holder !== holder) return false
      writeAtomic(this.leasePath(id), JSON.stringify({ ...existing, expiresAt: this.clock.now() + ttlMs }))
      return true
    })
  }

  releaseLease(id: string, holder: string): boolean {
    return this.withLeaseLock(id, false, () => {
      const existing = this.readLease(id)
      if (!existing) return true
      if (existing.holder !== holder) return false
      try {
        unlinkSync(this.leasePath(id))
        return true
      } catch {
        return false
      }
    })
  }

  /**
   * Release a lease regardless of its holder. Used only by an explicit
   * operator stop, which must end the mission even when a (possibly stale)
   * remote worker still holds the lease. Once the durable status is terminal
   * the old holder can no longer write, and its heartbeat refresh fails.
   */
  forceReleaseLease(id: string): boolean {
    return this.withLeaseLock(id, false, () => {
      if (!existsSync(this.leasePath(id))) return true
      try {
        unlinkSync(this.leasePath(id))
        return true
      } catch {
        return false
      }
    })
  }

  leaseIsLive(id: string): boolean {
    const lease = this.readLease(id)
    return Boolean(lease && lease.expiresAt > this.clock.now())
  }
}

function isValidMissionId(id: string): boolean {
  return /^MSN-[A-Za-z0-9_-]+$/.test(id)
}

function sleepSync(ms: number): void {
  try {
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)
  } catch {
    const until = Date.now() + ms
    while (Date.now() < until) {
      // fallback busy wait when Atomics.wait is unavailable
    }
  }
}

function acquireLockDir(lockPath: string): void {
  const deadline = Date.now() + 4_000
  while (true) {
    try {
      mkdirSync(lockPath)
      writeAtomic(join(lockPath, "owner"), JSON.stringify({ pid: process.pid, host: hostname(), at: Date.now() }))
      return
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error
      if (lockDirIsStale(lockPath)) {
        try {
          rmSync(lockPath, { recursive: true, force: true })
        } catch {
          // another worker may have reclaimed it first
        }
        continue
      }
      if (Date.now() > deadline) throw new Error(`lease lock timeout: ${lockPath}`)
      sleepSync(4)
    }
  }
}

/**
 * A lease lock left behind by a dead process (or one older than a few seconds
 * with no live owner) must not wedge the mission forever.
 */
function lockDirIsStale(lockPath: string): boolean {
  try {
    const ownerPath = join(lockPath, "owner")
    if (existsSync(ownerPath)) {
      try {
        const owner = JSON.parse(readFileSync(ownerPath, "utf-8")) as { pid?: number; host?: string; at?: number }
        if (owner.host === hostname() && typeof owner.pid === "number") {
          // Same host: the pid is authoritative. Never steal a lock from a
          // live process just because it was held for a while.
          return !isProcessAlive(owner.pid)
        }
        if (typeof owner.at === "number" && Date.now() - owner.at > 10_000) return true
      } catch {
        // unreadable owner file: fall through to age check
      }
    }
    const stat = statSync(lockPath)
    return Date.now() - stat.mtimeMs > 10_000
  } catch {
    return false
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

function writeAtomic(path: string, content: string): void {
  const tmp = `${path}.${randomUUID().slice(0, 8)}.tmp`
  const fd = openSync(tmp, "w", 0o600)
  try {
    writeSync(fd, content)
  } finally {
    closeSync(fd)
  }
  renameSync(tmp, path)
}
