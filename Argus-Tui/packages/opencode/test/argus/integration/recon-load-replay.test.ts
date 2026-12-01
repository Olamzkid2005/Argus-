import { afterAll, describe, expect, test } from "bun:test"
import { mkdtempSync, rmSync, existsSync } from "fs"
import { join } from "path"
import { tmpdir } from "os"
import { EngagementStore } from "../../../src/argus/engagement/store"
import { mergeFinding } from "../../../src/argus/engagement/finding-identity"
import type { NormalizedFinding } from "../../../src/argus/shared/types"

/**
 * Worker Stability Gate — replay of the reconnaissance load that killed a live
 * worker (ENG-mx4emgog-27).
 *
 * That run's recon phase reported 27,132 findings while the engagement store
 * held 92. This replays the same shape — a crawl emitting one observation per
 * discovered path — through the real dedupe and the real store, and pins the
 * two numbers the run must report separately:
 *
 *   observations  what the phase emitted (large, crawler noise)
 *   retained      what the store keeps after identity dedupe and rollup
 *
 * It is a bounded-time assertion, not a security test: the point is that load
 * this size is processed to completion, and that the retained count is what the
 * report will show.
 */

const OBSERVATIONS = 27_132
const ENGAGEMENT = "ENG-recon-load-replay"
const now = new Date().toISOString()

let dbDir: string

afterAll(() => {
  if (dbDir && existsSync(dbDir)) {
    try { rmSync(dbDir, { recursive: true, force: true, maxRetries: 3 }) } catch {}
  }
})

function makeStore(): EngagementStore {
  if (!dbDir) dbDir = mkdtempSync(join(tmpdir(), "argus-recon-load-"))
  return new EngagementStore(join(dbDir, `replay-${Date.now()}-${Math.random().toString(36).slice(2, 6)}.db`))
}

/**
 * One crawl observation. The captured run emitted paths like
 * `/2fa/text/image/text/text` — the same handful of routes repeated with
 * different asset descendants — which is what made the count explode while the
 * underlying finding set stayed tiny.
 */
function observation(i: number): NormalizedFinding {
  const routes = ["/", "/login", "/api/users", "/graphql", "/rest/products", "/admin"]
  const suffixes = ["", "?q=1", "#top"]
  const route = routes[i % routes.length] + suffixes[Math.floor(i / routes.length) % suffixes.length]
  return {
    id: `replay-${i}`,
    title: `Discovered endpoint: ${route}`,
    severity: 0,
    confidence: 1,
    status: "PENDING",
    description: "Endpoint discovered by crawl",
    tool: "katana",
    phase: "phase-0-recon",
    url: `http://127.0.0.1:3000${route}`,
    created_at: now,
    updated_at: now,
  }
}

describe("recon load replay (27,132 observations)", () => {
  test("merge dedupe keeps the list bounded, not 27k long", () => {
    const merged: NormalizedFinding[] = []
    const started = performance.now()
    for (let i = 0; i < OBSERVATIONS; i++) mergeFinding(merged, observation(i))
    const elapsed = performance.now() - started

    // 6 routes x 3 suffixes = 18 distinct URLs, emitted 27,132 times.
    expect(merged.length).toBe(18)
    // Identity merging must stay linear-ish in practice, not quadratic over 27k.
    expect(elapsed).toBeLessThan(10_000)
  })

  test("the store retains the deduplicated set and reports the same count it was given", () => {
    const store = makeStore()
    const observations: NormalizedFinding[] = []
    for (let i = 0; i < OBSERVATIONS; i++) observations.push(observation(i))

    const started = performance.now()
    let threw: Error | null = null
    try {
      store.saveFindings(ENGAGEMENT, observations)
    } catch (err) {
      threw = err as Error
    }
    const elapsed = performance.now() - started

    // The gate: this must complete. A crash here is the worker-stability defect.
    expect(threw).toBeNull()
    expect(elapsed).toBeLessThan(60_000)

    const retained = store.getFindings(ENGAGEMENT)
    // The store's own dedupe is the authority: the run must report this number,
    // not the 27,132 observations that fed it.
    expect(retained.length).toBeGreaterThan(0)
    expect(retained.length).toBeLessThan(OBSERVATIONS)
    expect(retained.length).toBeLessThanOrEqual(18)

    // Every retained finding is attributable — an anonymous row is refused.
    for (const finding of retained) expect((finding.tool ?? "").trim().length).toBeGreaterThan(0)
  })

  test("a second save of the same observations does not grow the store", () => {
    const store = makeStore()
    const observations: NormalizedFinding[] = []
    for (let i = 0; i < OBSERVATIONS; i++) observations.push(observation(i))

    store.saveFindings(ENGAGEMENT, observations)
    const first = store.getFindings(ENGAGEMENT).length
    store.saveFindings(ENGAGEMENT, observations)
    const second = store.getFindings(ENGAGEMENT).length

    // Re-persisting the same crawl (which happens at every phase boundary) must
    // be idempotent, or the stored count drifts upward with each phase.
    expect(second).toBe(first)
  })
})
