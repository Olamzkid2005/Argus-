import { describe, expect, test } from "bun:test"
import {
  BrowserSlotCapacityError,
  BrowserSlotLimiter,
} from "../../../../src/argus/browser/slots"

function limiter(capacity: number, overflow: "queue" | "reject" = "queue") {
  return new BrowserSlotLimiter({ capacity, overflow, env: {} })
}

describe("browser slot capacity", () => {
  test("reject overflow fails immediately at capacity", async () => {
    const slots = limiter(2, "reject")
    const first = await slots.acquire("eng-a")
    const second = await slots.acquire("eng-b")
    expect(first.slotId).not.toBe(second.slotId)
    await expect(slots.acquire("eng-c")).rejects.toBeInstanceOf(BrowserSlotCapacityError)
    expect(slots.stats()).toMatchObject({ capacity: 2, active: 2, totalRejected: 1 })
    first.release()
    second.release()
    expect(slots.stats().active).toBe(0)
  })

  test("queue waits for a release instead of exceeding capacity", async () => {
    const slots = limiter(1)
    const first = await slots.acquire("eng-a")
    let secondGranted = false
    const secondPromise = slots.acquire("eng-b", 5_000).then((lease) => {
      secondGranted = true
      return lease
    })
    await Bun.sleep(50)
    expect(secondGranted).toBe(false)
    expect(slots.stats().waiting).toBe(1)
    first.release()
    const second = await secondPromise
    expect(secondGranted).toBe(true)
    expect(second.slotId).not.toBe(first.slotId)
    expect(slots.stats()).toMatchObject({ active: 1, waiting: 0, peak: 1 })
    second.release()
    expect(slots.stats()).toMatchObject({ active: 0, available: 1, peak: 1 })
  })

  test("a queue timeout is a refusal, not an unbounded session", async () => {
    const slots = limiter(1)
    const first = await slots.acquire("eng-a")
    await expect(slots.acquire("eng-b", 50)).rejects.toBeInstanceOf(
      BrowserSlotCapacityError,
    )
    expect(slots.stats().active).toBe(1)
    expect(slots.stats().waiting).toBe(0)
    first.release()
  })

  test("release is idempotent and cannot free another lease", async () => {
    const slots = limiter(1)
    const first = await slots.acquire("eng-a")
    first.release()
    first.release()
    const second = await slots.acquire("eng-b")
    expect(slots.stats().active).toBe(1)
    // A second release of an already-released lease must not free the new one.
    first.release()
    expect(slots.stats().active).toBe(1)
    second.release()
    expect(slots.stats().active).toBe(0)
  })

  test("one hundred reservations have unique IDs and exact capacity", async () => {
    const slots = limiter(100, "reject")
    const leases = []
    for (let index = 0; index < 100; index += 1) {
      leases.push(await slots.acquire(`eng-${index}`))
    }
    expect(new Set(leases.map((lease) => lease.slotId)).size).toBe(100)
    expect(slots.stats()).toMatchObject({
      capacity: 100,
      active: 100,
      available: 0,
      peak: 100,
      totalOpened: 100,
    })
    for (const lease of leases) lease.release()
    expect(slots.stats().active).toBe(0)
  })

  test("an engagement is required and invalid capacity fails closed", async () => {
    const slots = limiter(1)
    await expect(slots.acquire(" ")).rejects.toBeInstanceOf(BrowserSlotCapacityError)
    expect(
      () =>
        new BrowserSlotLimiter({
          env: { ARGUS_BROWSER_SLOT_CAPACITY: "not-a-number" } as NodeJS.ProcessEnv,
        }),
    ).toThrow(/ARGUS_BROWSER_SLOT_CAPACITY/)
    expect(
      () =>
        new BrowserSlotLimiter({
          env: { ARGUS_BROWSER_SLOT_OVERFLOW: "unbounded" } as NodeJS.ProcessEnv,
        }),
    ).toThrow(/ARGUS_BROWSER_SLOT_OVERFLOW/)
  })
})
