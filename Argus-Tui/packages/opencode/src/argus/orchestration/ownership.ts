/**
 * Engagement execution lease with renewal and fencing.
 *
 * A lease has a monotonically increasing fencing token. The owner must renew
 * with its token; after another process takes over, renewal fails and every
 * ownership check throws so the stale process stops dispatching new work.
 */

import type { EngagementOwner, ITaskStore } from "./types"

export interface EngagementLease {
  ownerId: string
  fencingToken: number
  lost: boolean
  touch(): boolean
  assertOwned(): void
  release(): void
  stop(): void
}

export function acquireEngagementLease(
  store: ITaskStore,
  engagementId: string,
  ownerId: string,
  options?: { ttlMs?: number; onLost?: (holder: EngagementOwner | null) => void },
): { acquired: true; lease: EngagementLease } | { acquired: false; holder: EngagementOwner | null } {
  const ttlMs = options?.ttlMs ?? 15 * 60 * 1000
  const claimed = store.claimEngagementOwner(engagementId, ownerId, ttlMs)
  if (!claimed.acquired) return { acquired: false, holder: claimed.owner }
  const fencingToken = claimed.owner?.fencingToken ?? 0
  let released = false
  let timer: ReturnType<typeof setInterval> | null = null

  const lease: EngagementLease = {
    ownerId,
    fencingToken,
    lost: false,
    touch(): boolean {
      if (released || lease.lost) return false
      try {
        if (typeof store.renewEngagementOwner === "function") {
          const renewed = store.renewEngagementOwner(engagementId, ownerId, fencingToken, ttlMs)
          if (!renewed.renewed) {
            lease.lost = true
            options?.onLost?.(renewed.owner)
            return false
          }
          return true
        }
        const current = store.getEngagementOwner(engagementId)
        if (!current || current.ownerId !== ownerId || (current.fencingToken ?? 0) !== fencingToken) {
          lease.lost = true
          options?.onLost?.(current)
          return false
        }
        return true
      } catch {
        // A transient renewal error must not silently extend ownership; the
        // next ownership check or lease expiry stops dispatch.
        return false
      }
    },
    assertOwned(): void {
      if (released) throw new Error(`Engagement ${engagementId} execution ownership was released`)
      const current = store.getEngagementOwner(engagementId)
      if (
        lease.lost ||
        !current ||
        current.ownerId !== ownerId ||
        (current.fencingToken ?? 0) !== fencingToken
      ) {
        if (!lease.lost) {
          lease.lost = true
          options?.onLost?.(current)
        }
        throw new Error(
          `Engagement ${engagementId} execution ownership was lost to ${current?.ownerId ?? "expired lease"}; stopping stale work`,
        )
      }
    },
    release(): void {
      if (released) return
      released = true
      if (timer) clearInterval(timer)
      timer = null
      try {
        store.releaseEngagementOwner(engagementId, ownerId)
      } catch {
        // Release is best-effort; the lease expires on its own.
      }
    },
    stop(): void {
      if (timer) clearInterval(timer)
      timer = null
    },
  }

  // Renew at one third of the lease duration so a long assessment keeps its
  // lease. unref() prevents the heartbeat from keeping a short-lived process alive.
  const intervalMs = Math.max(1000, Math.floor(ttlMs / 3))
  timer = setInterval(() => lease.touch(), intervalMs)
  if (typeof (timer as { unref?: () => void }).unref === "function") {
    (timer as { unref?: () => void }).unref?.()
  }
  return { acquired: true, lease }
}
