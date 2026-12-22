/**
 * Repair persistence.
 *
 * Repair records reuse the existing root `argus.db` store (the repair_records /
 * repair_events tables added to EngagementStore, argus.db) instead of a new
 * persistence architecture. This module only adapts the store to a small typed
 * interface and wraps it defensively: a persistence failure must never
 * destabilize the TUI or the engagement, so every operation degrades to
 * in-memory/no-op.
 */

import { EngagementStore } from "../engagement/store"
import type { RepairEvent, RepairRecord } from "./types"

export interface RepairPersistence {
  saveRecord(record: RepairRecord): void
  getRecord(id: string): RepairRecord | null
  listRecords(filter?: { status?: string; fingerprint?: string; engagementId?: string; limit?: number }): RepairRecord[]
  appendEvent(repairId: string, kind: string, detail: string, metadata?: Record<string, unknown>): void
  getEvents(repairId: string): RepairEvent[]
  /** Mirror an engagement-scoped audit entry into the existing audit_log. */
  appendAuditLog?(engagementId: string, eventType: string, message: string, metadata?: Record<string, unknown>): void
}

export class EngagementRepairPersistence implements RepairPersistence {
  constructor(private readonly store: EngagementStore) {}

  saveRecord(record: RepairRecord): void {
    this.store.saveRepairRecord(record as unknown as Record<string, unknown>)
  }

  getRecord(id: string): RepairRecord | null {
    return (this.store.getRepairRecord(id) as unknown as RepairRecord | null) ?? null
  }

  listRecords(filter?: { status?: string; fingerprint?: string; engagementId?: string; limit?: number }): RepairRecord[] {
    return this.store.listRepairRecords(filter) as unknown as RepairRecord[]
  }

  appendEvent(repairId: string, kind: string, detail: string, metadata?: Record<string, unknown>): void {
    this.store.appendRepairEvent(repairId, kind, detail, metadata)
  }

  getEvents(repairId: string): RepairEvent[] {
    return this.store.getRepairEvents(repairId).map((event) => ({
      id: event.id,
      repairId: event.repairId,
      kind: event.kind,
      detail: event.detail,
      metadata: event.metadata,
      createdAt: event.createdAt,
    }))
  }

  appendAuditLog(engagementId: string, eventType: string, message: string, metadata?: Record<string, unknown>): void {
    this.store.appendAuditLog(engagementId, eventType, message, metadata)
  }
}

/** In-memory persistence used when the database is unavailable and in tests. */
export class MemoryRepairPersistence implements RepairPersistence {
  private records = new Map<string, RepairRecord>()
  private events = new Map<string, RepairEvent[]>()
  private seq = 0
  readonly auditLog: Array<{ engagementId: string; eventType: string; message: string; metadata?: Record<string, unknown> }> = []

  saveRecord(record: RepairRecord): void {
    this.records.set(record.id, { ...record, changedFiles: [...record.changedFiles], regressionTests: [...record.regressionTests] })
  }

  getRecord(id: string): RepairRecord | null {
    const record = this.records.get(id)
    return record ? { ...record } : null
  }

  listRecords(filter?: { status?: string; fingerprint?: string; engagementId?: string; limit?: number }): RepairRecord[] {
    let rows = Array.from(this.records.values())
    if (filter?.status) rows = rows.filter((r) => r.status === filter.status)
    if (filter?.fingerprint) rows = rows.filter((r) => r.fingerprint === filter.fingerprint)
    if (filter?.engagementId) rows = rows.filter((r) => r.engagementId === filter.engagementId)
    rows.sort((a, b) => b.createdAt - a.createdAt)
    return rows.slice(0, filter?.limit && filter.limit > 0 ? filter.limit : 100).map((r) => ({ ...r }))
  }

  appendEvent(repairId: string, kind: string, detail: string, metadata?: Record<string, unknown>): void {
    const list = this.events.get(repairId) ?? []
    list.push({ id: `rev-${++this.seq}`, repairId, kind, detail, metadata, createdAt: Date.now() })
    this.events.set(repairId, list)
  }

  getEvents(repairId: string): RepairEvent[] {
    return [...(this.events.get(repairId) ?? [])]
  }

  appendAuditLog(engagementId: string, eventType: string, message: string, metadata?: Record<string, unknown>): void {
    this.auditLog.push({ engagementId, eventType, message, metadata })
  }
}

/**
 * Defensive wrapper: persistence errors are contained here, never propagated.
 * `failures` counts them so the coordinator can report degraded persistence.
 */
export class SafeRepairPersistence implements RepairPersistence {
  failures = 0
  lastError?: string

  constructor(private readonly inner: RepairPersistence) {}

  private guard<T>(work: () => T, fallback: T): T {
    try {
      return work()
    } catch (error) {
      this.failures++
      this.lastError = error instanceof Error ? error.message : String(error)
      return fallback
    }
  }

  saveRecord(record: RepairRecord): void {
    this.guard(() => this.inner.saveRecord(record), undefined)
  }

  getRecord(id: string): RepairRecord | null {
    return this.guard(() => this.inner.getRecord(id), null)
  }

  listRecords(filter?: { status?: string; fingerprint?: string; engagementId?: string; limit?: number }): RepairRecord[] {
    return this.guard(() => this.inner.listRecords(filter), [])
  }

  appendEvent(repairId: string, kind: string, detail: string, metadata?: Record<string, unknown>): void {
    this.guard(() => this.inner.appendEvent(repairId, kind, detail, metadata), undefined)
  }

  getEvents(repairId: string): RepairEvent[] {
    return this.guard(() => this.inner.getEvents(repairId), [])
  }

  appendAuditLog(engagementId: string, eventType: string, message: string, metadata?: Record<string, unknown>): void {
    if (!this.inner.appendAuditLog) return
    this.guard(() => this.inner.appendAuditLog!(engagementId, eventType, message, metadata), undefined)
  }
}

let _defaultPersistence: SafeRepairPersistence | null = null

/** Lazily create the default persistence backed by the existing argus.db store. */
export function getRepairPersistence(): SafeRepairPersistence {
  if (_defaultPersistence) return _defaultPersistence
  try {
    const store = new EngagementStore()
    _defaultPersistence = new SafeRepairPersistence(new EngagementRepairPersistence(store))
  } catch {
    _defaultPersistence = new SafeRepairPersistence(new MemoryRepairPersistence())
  }
  return _defaultPersistence
}

/** Test seam. */
export function resetRepairPersistence(): void {
  _defaultPersistence = null
}
