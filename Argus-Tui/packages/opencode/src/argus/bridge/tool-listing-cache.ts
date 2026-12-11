/**
 * Bounded cache for MCP tool listings (`list_tools` metadata).
 *
 * What it caches: tool names, descriptions, input schemas and the other
 * listing metadata the worker publishes. What it must never hold:
 * authorization decisions, engagement policy verdicts, scope approvals,
 * egress permissions, execution approvals or credentials. A cache hit is
 * *not* permission to run a tool: execution always goes through the live
 * worker, which enforces the Python policy boundary itself.
 *
 * Identity: an entry belongs to one MCP server (config fingerprint), one
 * engagement scope and one connection generation. A worker restart bumps the
 * generation, so the next lookup misses instead of serving a listing from a
 * process that no longer exists.
 */

export interface ToolListingKeyParts {
  /** Stable MCP server identity (worker path + interpreter). */
  server: string
  /** Fingerprint of the configuration that shapes the listing. */
  config: string
  /** Engagement scope. Engagements never share a listing. */
  engagement: string
  /** Connection generation: changes on every spawn or teardown. */
  generation: number
}

export interface ToolListingEntry<T> {
  tools: T[]
  /** When the listing was fetched (ms since epoch). */
  fetchedAt: number
  /** Generation the listing was fetched under. */
  generation: number
}

export interface ToolListingCacheOptions {
  /** Maximum number of live entries. Oldest entries are evicted first. */
  maxEntries?: number
  /** Time-to-live in ms. 0 or Infinity disables expiry. */
  ttlMs?: number
  /** Clock, injectable for deterministic tests. */
  now?: () => number
}

const DEFAULT_MAX_ENTRIES = 16
const DEFAULT_TTL_MS = 5 * 60_000

export function toolListingKey(parts: ToolListingKeyParts): string {
  // NUL-separated so no field can bleed into its neighbour.
  return [parts.server, parts.config, `eng:${parts.engagement}`, `gen:${parts.generation}`].join("\0")
}

export class ToolListingCache<T> {
  /** Insertion-ordered: re-inserting on hit makes the first key the LRU one. */
  private readonly entries = new Map<string, ToolListingEntry<T>>()
  /** In-flight fetches per key, so concurrent misses share one request. */
  private readonly inflight = new Map<string, Promise<T[]>>()
  private readonly maxEntries: number
  private readonly ttlMs: number
  private readonly now: () => number

  private hits = 0
  private misses = 0
  private coalesced = 0

  constructor(options?: ToolListingCacheOptions) {
    this.maxEntries = Math.max(1, options?.maxEntries ?? DEFAULT_MAX_ENTRIES)
    this.ttlMs = options?.ttlMs ?? DEFAULT_TTL_MS
    this.now = options?.now ?? Date.now
  }

  private expired(entry: ToolListingEntry<T>): boolean {
    if (!Number.isFinite(this.ttlMs) || this.ttlMs <= 0) return false
    return this.now() - entry.fetchedAt >= this.ttlMs
  }

  /** A live entry for this key, or undefined. Expired entries are dropped. */
  get(key: string): ToolListingEntry<T> | undefined {
    const entry = this.entries.get(key)
    if (!entry) return undefined
    if (this.expired(entry)) {
      this.entries.delete(key)
      return undefined
    }
    // Refresh recency.
    this.entries.delete(key)
    this.entries.set(key, entry)
    return entry
  }

  set(key: string, tools: T[], generation: number): void {
    this.entries.delete(key)
    this.entries.set(key, { tools, fetchedAt: this.now(), generation })
    while (this.entries.size > this.maxEntries) {
      const oldest = this.entries.keys().next().value
      if (oldest === undefined) break
      this.entries.delete(oldest)
    }
  }

  /**
   * Return a cached listing or fetch one. Concurrent callers for the same key
   * await the same fetch: a cold start with ten callers still costs one
   * `list_tools`, not ten. `isCurrent` is checked before storing, so a fetch
   * that resolves after a restart cannot publish a stale listing.
   */
  async getOrFetch(
    key: string,
    generation: number,
    fetch: () => Promise<T[]>,
    isCurrent?: () => boolean,
  ): Promise<{ tools: T[]; hit: boolean }> {
    const cached = this.get(key)
    if (cached) {
      this.hits++
      return { tools: cached.tools, hit: true }
    }
    this.misses++
    const pending = this.inflight.get(key)
    if (pending) {
      this.coalesced++
      return { tools: await pending, hit: false }
    }
    const promise = fetch()
      .then((tools) => {
        if (!isCurrent || isCurrent()) this.set(key, tools, generation)
        return tools
      })
      .finally(() => {
        this.inflight.delete(key)
      })
    this.inflight.set(key, promise)
    return { tools: await promise, hit: false }
  }

  /** Drop one entry (stale tool, unknown tool, config change). */
  invalidate(key: string): boolean {
    this.inflight.delete(key)
    return this.entries.delete(key)
  }

  /** Drop every entry whose generation is older than `generation`. */
  invalidateOlderThan(generation: number): number {
    let removed = 0
    for (const [key, entry] of this.entries) {
      if (entry.generation < generation) {
        this.entries.delete(key)
        removed++
      }
    }
    return removed
  }

  /** Drop every entry for one engagement (engagement teardown). */
  invalidateEngagement(engagement: string): number {
    const marker = `\0eng:${engagement}\0`
    let removed = 0
    for (const key of [...this.entries.keys()]) {
      if (key.includes(marker)) {
        this.entries.delete(key)
        removed++
      }
    }
    return removed
  }

  clear(): void {
    this.entries.clear()
    this.inflight.clear()
  }

  get size(): number {
    return this.entries.size
  }

  stats(): { entries: number; inflight: number; hits: number; misses: number; coalesced: number } {
    return {
      entries: this.entries.size,
      inflight: this.inflight.size,
      hits: this.hits,
      misses: this.misses,
      coalesced: this.coalesced,
    }
  }
}
