/**
 * Process-wide browser slot capacity.
 *
 * Each confined session is already its own supervisor process, proxy, profile
 * and token. This module adds the missing operational limit: how many such
 * sessions may exist at once. A slot is reserved before the supervisor starts
 * and released only when the session is stopped, so capacity is a real
 * concurrency bound rather than a number in a config file.
 *
 * The default is 100. `ARGUS_BROWSER_SLOT_CAPACITY` overrides it and
 * `ARGUS_BROWSER_SLOT_OVERFLOW` selects `queue` (wait for a free slot) or
 * `reject` (fail immediately). An invalid value fails closed: it is a
 * configuration error, not a reason to run unbounded.
 */

import { randomUUID } from "node:crypto"

export const DEFAULT_BROWSER_SLOT_CAPACITY = 100
export const MAX_BROWSER_SLOT_CAPACITY = 1000

export class BrowserSlotCapacityError extends Error {
  constructor(message: string) {
    super(message)
    this.name = "BrowserSlotCapacityError"
  }
}

export type BrowserSlotOverflow = "queue" | "reject"

export interface BrowserSlotLimiterOptions {
  capacity?: number
  overflow?: BrowserSlotOverflow | string
  env?: NodeJS.ProcessEnv
}

export interface BrowserSlotLease {
  readonly slotId: string
  readonly engagementId: string
  /** Idempotent: a second release cannot free another slot. */
  release(): void
}

interface Waiter {
  engagementId: string
  resolve: (lease: BrowserSlotLease) => void
  reject: (error: Error) => void
  timer: ReturnType<typeof setTimeout> | null
}

function configuredCapacity(env: NodeJS.ProcessEnv): number {
  const raw = (env.ARGUS_BROWSER_SLOT_CAPACITY ?? "").trim()
  if (!raw) return DEFAULT_BROWSER_SLOT_CAPACITY
  const parsed = Number(raw)
  if (!Number.isInteger(parsed) || parsed < 1 || parsed > MAX_BROWSER_SLOT_CAPACITY) {
    throw new BrowserSlotCapacityError(
      `ARGUS_BROWSER_SLOT_CAPACITY must be an integer from 1 to ${MAX_BROWSER_SLOT_CAPACITY}, not ${raw}`,
    )
  }
  return parsed
}

function configuredOverflow(env: NodeJS.ProcessEnv): BrowserSlotOverflow {
  const raw = (env.ARGUS_BROWSER_SLOT_OVERFLOW ?? "queue").trim().toLowerCase()
  if (raw === "queue" || raw === "reject") return raw
  throw new BrowserSlotCapacityError(
    `ARGUS_BROWSER_SLOT_OVERFLOW must be 'queue' or 'reject', not ${raw}`,
  )
}

export class BrowserSlotLimiter {
  readonly capacity: number
  readonly overflow: BrowserSlotOverflow
  private readonly active = new Map<string, string>()
  private readonly waiters: Waiter[] = []
  private peak = 0
  private totalOpened = 0
  private totalRejected = 0

  constructor(options: BrowserSlotLimiterOptions = {}) {
    const env = options.env ?? process.env
    this.capacity = options.capacity ?? configuredCapacity(env)
    if (
      !Number.isInteger(this.capacity) ||
      this.capacity < 1 ||
      this.capacity > MAX_BROWSER_SLOT_CAPACITY
    ) {
      throw new BrowserSlotCapacityError(
        `browser slot capacity must be an integer from 1 to ${MAX_BROWSER_SLOT_CAPACITY}`,
      )
    }
    this.overflow = (options.overflow as BrowserSlotOverflow) ?? configuredOverflow(env)
    if (this.overflow !== "queue" && this.overflow !== "reject") {
      throw new BrowserSlotCapacityError("browser slot overflow must be 'queue' or 'reject'")
    }
  }

  private newSlotId(): string {
    let id = `slot-${randomUUID()}`
    while (this.active.has(id)) id = `slot-${randomUUID()}`
    return id
  }

  private grant(engagementId: string): BrowserSlotLease {
    const slotId = this.newSlotId()
    this.active.set(slotId, engagementId)
    this.totalOpened += 1
    this.peak = Math.max(this.peak, this.active.size)
    let released = false
    return {
      slotId,
      engagementId,
      release: () => {
        if (released) return
        released = true
        this.release(slotId)
      },
    }
  }

  /**
   * Reserve one slot. `timeoutMs` applies only to the `queue` policy.
   * A timeout is a refusal; it never yields an unbounded session.
   */
  acquire(engagementId: string, timeoutMs = 60_000): Promise<BrowserSlotLease> {
    if (!engagementId.trim()) {
      return Promise.reject(
        new BrowserSlotCapacityError("a browser slot needs an engagement to bind to"),
      )
    }
    if (this.active.size < this.capacity) {
      return Promise.resolve(this.grant(engagementId))
    }
    if (this.overflow === "reject") {
      this.totalRejected += 1
      return Promise.reject(
        new BrowserSlotCapacityError(
          `all ${this.capacity} browser slots are in use; the run is refused`,
        ),
      )
    }
    if (timeoutMs <= 0) {
      this.totalRejected += 1
      return Promise.reject(
        new BrowserSlotCapacityError(
          `no browser slot became free; capacity is ${this.capacity}`,
        ),
      )
    }
    return new Promise<BrowserSlotLease>((resolve, reject) => {
      const waiter: Waiter = {
        engagementId,
        resolve,
        reject,
        timer: setTimeout(() => {
          const index = this.waiters.indexOf(waiter)
          if (index !== -1) this.waiters.splice(index, 1)
          this.totalRejected += 1
          reject(
            new BrowserSlotCapacityError(
              `no browser slot became free within ${timeoutMs}ms; capacity is ${this.capacity}`,
            ),
          )
        }, timeoutMs),
      }
      this.waiters.push(waiter)
    })
  }

  private release(slotId: string): void {
    if (!this.active.delete(slotId)) return
    const next = this.waiters.shift()
    if (!next) return
    if (next.timer) clearTimeout(next.timer)
    next.resolve(this.grant(next.engagementId))
  }

  stats(): {
    capacity: number
    overflow: BrowserSlotOverflow
    active: number
    available: number
    peak: number
    totalOpened: number
    totalRejected: number
    waiting: number
  } {
    return {
      capacity: this.capacity,
      overflow: this.overflow,
      active: this.active.size,
      available: Math.max(0, this.capacity - this.active.size),
      peak: this.peak,
      totalOpened: this.totalOpened,
      totalRejected: this.totalRejected,
      waiting: this.waiters.length,
    }
  }
}

let shared: BrowserSlotLimiter | null = null

/** The process-wide limiter used by production browser sessions. */
export function browserSlotLimiter(): BrowserSlotLimiter {
  if (!shared) shared = new BrowserSlotLimiter()
  return shared
}

/** Tests only: forget the process-wide limiter and its reservations. */
export function resetBrowserSlotLimiter(): void {
  if (process.env.NODE_ENV === "production") {
    throw new BrowserSlotCapacityError(
      "resetting the browser slot limiter is a test-only operation",
    )
  }
  shared = null
}
