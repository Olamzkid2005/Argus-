import { describe, expect, test } from "bun:test"
import { ToolListingCache, toolListingKey } from "../../../../src/argus/bridge/tool-listing-cache"

interface Tool {
  name: string
}

const key = (over: Partial<{ server: string; config: string; engagement: string; generation: number }> = {}) =>
  toolListingKey({
    server: over.server ?? "/py\0/worker/mcp_server.py",
    config: over.config ?? "scope:example.com",
    engagement: over.engagement ?? "example.com",
    generation: over.generation ?? 1,
  })

function makeCache(options?: { maxEntries?: number; ttlMs?: number; now?: () => number }) {
  return new ToolListingCache<Tool>(options)
}

describe("ToolListingCache", () => {
  test("initial miss fetches once and stores the listing", async () => {
    const cache = makeCache()
    let calls = 0
    const { tools, hit } = await cache.getOrFetch(key(), 1, async () => {
      calls++
      return [{ name: "nmap" }]
    })
    expect(hit).toBe(false)
    expect(calls).toBe(1)
    expect(tools).toEqual([{ name: "nmap" }])
    expect(cache.size).toBe(1)
    expect(cache.stats().misses).toBe(1)
  })

  test("repeated request is a hit with no second fetch", async () => {
    const cache = makeCache()
    let calls = 0
    const fetch = async () => {
      calls++
      return [{ name: "nmap" }]
    }
    await cache.getOrFetch(key(), 1, fetch)
    const second = await cache.getOrFetch(key(), 1, fetch)
    expect(second.hit).toBe(true)
    expect(calls).toBe(1)
    expect(cache.stats().hits).toBe(1)
  })

  test("cache-key isolation: a different server is a separate entry", async () => {
    const cache = makeCache()
    await cache.getOrFetch(key({ server: "/py\0/a/mcp_server.py" }), 1, async () => [{ name: "a" }])
    const other = await cache.getOrFetch(key({ server: "/py\0/b/mcp_server.py" }), 1, async () => [{ name: "b" }])
    expect(other.hit).toBe(false)
    expect(other.tools).toEqual([{ name: "b" }])
    expect(cache.size).toBe(2)
  })

  test("engagement isolation: two engagements never share a listing", async () => {
    const cache = makeCache()
    await cache.getOrFetch(key({ engagement: "eng-1" }), 1, async () => [{ name: "scoped-1" }])
    const second = await cache.getOrFetch(key({ engagement: "eng-2" }), 1, async () => [{ name: "scoped-2" }])
    expect(second.hit).toBe(false)
    expect(second.tools).toEqual([{ name: "scoped-2" }])
  })

  test("config change produces a different key and a miss", async () => {
    const cache = makeCache()
    await cache.getOrFetch(key({ config: "scope:a" }), 1, async () => [{ name: "a" }])
    const changed = await cache.getOrFetch(key({ config: "scope:b" }), 1, async () => [{ name: "b" }])
    expect(changed.hit).toBe(false)
  })

  test("connection generation change is a miss, never the old listing", async () => {
    const cache = makeCache()
    await cache.getOrFetch(key({ generation: 1 }), 1, async () => [{ name: "old" }])
    const afterRestart = await cache.getOrFetch(key({ generation: 2 }), 2, async () => [{ name: "new" }])
    expect(afterRestart.hit).toBe(false)
    expect(afterRestart.tools).toEqual([{ name: "new" }])
  })

  test("concurrent misses for one key perform one fetch", async () => {
    const cache = makeCache()
    let calls = 0
    const fetch = async () => {
      calls++
      await new Promise((resolve) => setTimeout(resolve, 20))
      return [{ name: "nmap" }]
    }
    const results = await Promise.all([
      cache.getOrFetch(key(), 1, fetch),
      cache.getOrFetch(key(), 1, fetch),
      cache.getOrFetch(key(), 1, fetch),
    ])
    expect(calls).toBe(1)
    expect(results.every((r) => r.tools[0].name === "nmap")).toBe(true)
    expect(cache.stats().coalesced).toBe(2)
  })

  test("TTL expiry forces a refetch", async () => {
    let now = 1_000
    const cache = makeCache({ ttlMs: 100, now: () => now })
    let calls = 0
    const fetch = async () => {
      calls++
      return [{ name: "nmap" }]
    }
    await cache.getOrFetch(key(), 1, fetch)
    now += 50
    expect((await cache.getOrFetch(key(), 1, fetch)).hit).toBe(true)
    now += 60
    expect((await cache.getOrFetch(key(), 1, fetch)).hit).toBe(false)
    expect(calls).toBe(2)
  })

  test("bounded storage evicts the least recently used entry", async () => {
    const cache = makeCache({ maxEntries: 2 })
    await cache.getOrFetch(key({ engagement: "a" }), 1, async () => [{ name: "a" }])
    await cache.getOrFetch(key({ engagement: "b" }), 1, async () => [{ name: "b" }])
    // Refresh a so b is the LRU entry.
    await cache.getOrFetch(key({ engagement: "a" }), 1, async () => [{ name: "a" }])
    await cache.getOrFetch(key({ engagement: "c" }), 1, async () => [{ name: "c" }])
    expect(cache.size).toBe(2)
    expect(cache.get(key({ engagement: "b" }))).toBeUndefined()
    expect(cache.get(key({ engagement: "a" }))).toBeDefined()
  })

  test("explicit invalidation drops one entry", async () => {
    const cache = makeCache()
    await cache.getOrFetch(key(), 1, async () => [{ name: "nmap" }])
    expect(cache.invalidate(key())).toBe(true)
    expect(cache.size).toBe(0)
  })

  test("invalidateOlderThan removes only stale generations", async () => {
    const cache = makeCache()
    await cache.getOrFetch(key({ generation: 1 }), 1, async () => [{ name: "old" }])
    await cache.getOrFetch(key({ generation: 3 }), 3, async () => [{ name: "new" }])
    expect(cache.invalidateOlderThan(3)).toBe(1)
    expect(cache.size).toBe(1)
    expect(cache.get(key({ generation: 3 }))).toBeDefined()
  })

  test("invalidateEngagement removes only that engagement's entries", async () => {
    const cache = makeCache()
    await cache.getOrFetch(key({ engagement: "eng-1" }), 1, async () => [{ name: "one" }])
    await cache.getOrFetch(key({ engagement: "eng-2" }), 1, async () => [{ name: "two" }])
    expect(cache.invalidateEngagement("eng-1")).toBe(1)
    expect(cache.get(key({ engagement: "eng-1" }))).toBeUndefined()
    expect(cache.get(key({ engagement: "eng-2" }))).toBeDefined()
  })

  test("a fetch that resolves after a restart is not stored", async () => {
    const cache = makeCache()
    let current = true
    let resolveFetch: (tools: Tool[]) => void = () => {}
    const pending = cache.getOrFetch(
      key({ generation: 2 }),
      2,
      () => new Promise<Tool[]>((resolve) => { resolveFetch = resolve }),
      () => current,
    )
    // Simulate a restart before the fetch resolves.
    current = false
    resolveFetch([{ name: "stale" }])
    await pending
    expect(cache.size).toBe(0)
  })

  test("failure propagates and leaves no poisoned in-flight entry", async () => {
    const cache = makeCache()
    await expect(cache.getOrFetch(key(), 1, async () => { throw new Error("rpc failed") })).rejects.toThrow("rpc failed")
    const retry = await cache.getOrFetch(key(), 1, async () => [{ name: "nmap" }])
    expect(retry.hit).toBe(false)
    expect(retry.tools).toEqual([{ name: "nmap" }])
  })
})

describe("ToolListingCache invalidation races", () => {
  /** A fetch whose resolution is controlled by the test. */
  function deferredFetch<T>() {
    let resolve: (value: T[]) => void = () => {}
    let reject: (error: Error) => void = () => {}
    const promise = new Promise<T[]>((res, rej) => {
      resolve = res
      reject = rej
    })
    return { fetch: () => promise, resolve, reject }
  }

  test("an invalidated request cannot write its result (old resolves after invalidate)", async () => {
    const cache = makeCache()
    const first = deferredFetch<Tool>()
    const pending = cache.getOrFetch(key(), 1, first.fetch)
    cache.invalidate(key())
    first.resolve([{ name: "old" }])
    await pending
    expect(cache.get(key())).toBeUndefined()
    expect(cache.stats().staleDiscards).toBe(1)
  })

  test("an old request cannot delete a newer request's in-flight reference", async () => {
    const cache = makeCache()
    const old = deferredFetch<Tool>()
    const oldPending = cache.getOrFetch(key(), 1, old.fetch)
    // Invalidate and start a second request that is still in flight.
    cache.invalidate(key())
    const newer = deferredFetch<Tool>()
    const newPending = cache.getOrFetch(key(), 1, newer.fetch)
    // Old completes first; its finally must not remove the newer record.
    old.resolve([{ name: "old" }])
    await oldPending
    expect(cache.stats().inflight).toBe(1)
    // The newer request is still the one a third caller would join.
    const third = cache.getOrFetch(key(), 1, async () => [{ name: "third" }])
    expect(cache.stats().coalesced).toBe(1)
    newer.resolve([{ name: "new" }])
    await newPending
    expect((await third).tools).toEqual([{ name: "new" }])
  })

  test("a newer result is not overwritten by an older result (new resolves first)", async () => {
    const cache = makeCache()
    const old = deferredFetch<Tool>()
    const oldPending = cache.getOrFetch(key(), 1, old.fetch)
    cache.invalidate(key())
    const newer = deferredFetch<Tool>()
    const newPending = cache.getOrFetch(key(), 1, newer.fetch)
    // New completes first and stores.
    newer.resolve([{ name: "new" }])
    await newPending
    // Old completes later; it must not overwrite.
    old.resolve([{ name: "old" }])
    await oldPending
    expect(cache.get(key())?.tools).toEqual([{ name: "new" }])
  })

  test("clear() prevents earlier pending requests from repopulating the cache", async () => {
    const cache = makeCache()
    const first = deferredFetch<Tool>()
    const pending = cache.getOrFetch(key(), 1, first.fetch)
    cache.clear()
    first.resolve([{ name: "old" }])
    await pending
    expect(cache.size).toBe(0)
  })

  test("engagement invalidation blocks that engagement's outstanding requests", async () => {
    const cache = makeCache()
    const mine = deferredFetch<Tool>()
    const theirs = deferredFetch<Tool>()
    const minePending = cache.getOrFetch(key({ engagement: "eng-1" }), 1, mine.fetch)
    const theirsPending = cache.getOrFetch(key({ engagement: "eng-2" }), 1, theirs.fetch)
    cache.invalidateEngagement("eng-1")
    mine.resolve([{ name: "one" }])
    theirs.resolve([{ name: "two" }])
    await Promise.all([minePending, theirsPending])
    expect(cache.get(key({ engagement: "eng-1" }))).toBeUndefined()
    expect(cache.get(key({ engagement: "eng-2" }))?.tools).toEqual([{ name: "two" }])
  })

  test("generation invalidation blocks older outstanding requests only", async () => {
    const cache = makeCache()
    const old = deferredFetch<Tool>()
    const current = deferredFetch<Tool>()
    const oldPending = cache.getOrFetch(key({ generation: 1 }), 1, old.fetch)
    const currentPending = cache.getOrFetch(key({ generation: 3 }), 3, current.fetch)
    cache.invalidateOlderThan(3)
    old.resolve([{ name: "old" }])
    current.resolve([{ name: "new" }])
    await Promise.all([oldPending, currentPending])
    expect(cache.get(key({ generation: 1 }))).toBeUndefined()
    expect(cache.get(key({ generation: 3 }))?.tools).toEqual([{ name: "new" }])
  })
})
