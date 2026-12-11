#!/usr/bin/env bun
/**
 * MCP tool-listing cache benchmark.
 *
 * Measures the cost of `getTools()` against the REAL Python MCP worker: how
 * many actual `list_tools` RPCs are issued (cache misses), their latency, and
 * the hit/coalesced split for cold misses, warm hits, concurrent requests,
 * invalidation, reconnection and stale-tool recovery. The pre-cache behaviour
 * is one RPC per call, which is exactly the miss count here.
 *
 * Usage: bun run script/bench-tool-listing-cache.ts
 *
 * Machine load is printed with every run: conclusions taken above load 2 are
 * contaminated and must be labelled as such.
 */
import { execSync } from "child_process"
import { join } from "path"
import { WorkersBridge } from "../src/argus/bridge/mcp-client"
import { PROJECT_ROOT } from "../src/argus/shared/path"

const REAL_WORKER = join(PROJECT_ROOT, "argus-workers", "mcp_server.py")
const PYTHON = process.env.ARGUS_PYTHON || "python3"
const RUNS = Number(process.env.ARGUS_BENCH_RUNS ?? 5)

function loadAverage(): number {
  try {
    return Number(execSync("uptime").toString().match(/load averages?:\s*([\d.]+)/)?.[1] ?? Number.NaN)
  } catch {
    return Number.NaN
  }
}

function median(values: number[]): number {
  const sorted = [...values].sort((a, b) => a - b)
  const mid = Math.floor(sorted.length / 2)
  return sorted.length % 2 === 0 ? (sorted[mid - 1] + sorted[mid]) / 2 : sorted[mid]
}

const started = loadAverage()
process.env.ARGUS_MCP_READY_TIMEOUT_MS ??= "60000"

const bridge = new WorkersBridge(REAL_WORKER, PYTHON)
const tConnect = performance.now()
await bridge.connect()
const connectMs = performance.now() - tConnect
const tools = await bridge.getTools()

// Misses are counted per caller, so a coalesced caller also counts one: the
// actual list_tools RPCs are misses minus those that joined an in-flight fetch.
const misses = () => {
  const s = bridge.toolListingCacheStats()
  return s.misses - s.coalesced
}

const cold: number[] = []
const warm: number[] = []
for (let i = 0; i < RUNS; i++) {
  bridge.invalidateToolListing()
  let t = performance.now()
  await bridge.getTools()
  cold.push(performance.now() - t)
  t = performance.now()
  await bridge.getTools()
  warm.push(performance.now() - t)
}

// Concurrent cold misses: one shared list_tools for N callers.
bridge.invalidateToolListing()
const missesBeforeConcurrent = misses()
const tConcurrent = performance.now()
await Promise.all(Array.from({ length: 8 }, () => bridge.getTools()))
const concurrentMs = performance.now() - tConcurrent
const concurrentRpcs = misses() - missesBeforeConcurrent

// Reconnection: a new generation must miss, not serve the old listing.
// spawnChild() prefetches the listing during connect(), so the reconnect cost
// is measured from before disconnect to after the first post-reconnect call.
await bridge.getTools()
const genBefore = (bridge as any)._connectionGeneration
const missesBeforeReconnect = misses()
const tReconnect = performance.now()
await bridge.disconnect()
await bridge.connect()
const reconnectMs = performance.now() - tReconnect
await bridge.getTools()
const reconnectRpcs = misses() - missesBeforeReconnect
const genAfter = (bridge as any)._connectionGeneration

// Stale-tool recovery: the worker reports an unknown tool for a name the
// cached listing still contains, which invalidates the entry.
const staleTarget = tools[0]?.name ?? "nmap"
;(bridge as any)._mcpToolsCache = [{ name: staleTarget }]
;(bridge as any)._toolsEverFetched = true
const originalImpl = (bridge as any).sendRequest
;(bridge as any).sendRequest = async (method: string) => {
  if (method === "list_tools") return { tools: [{ name: staleTarget }] }
  throw new Error(`Unknown tool: ${staleTarget}`)
}
let staleInvalidated = false
try {
  await bridge.callTool(staleTarget, {})
} catch {
  // The current connection's entry must be gone (the cache may still hold
  // entries for older generations until the LRU evicts them).
  staleInvalidated = (bridge as any)._toolListingCache.get((bridge as any).toolListingCacheKey()) === undefined
}
;(bridge as any).sendRequest = originalImpl
const missesBeforeRecovery = misses()
await bridge.getTools()
const recoveryRpcs = misses() - missesBeforeRecovery

const stats = bridge.toolListingCacheStats()
const rss = process.memoryUsage().rss / (1024 * 1024)
await bridge.disconnect()

const ended = loadAverage()
console.log(JSON.stringify({
  toolCount: tools.length,
  runs: RUNS,
  loadStart: started,
  loadEnd: ended,
  contaminated: started >= 2 || ended >= 2,
  connectMs: Number(connectMs.toFixed(1)),
  coldListingMsMedian: Number(median(cold).toFixed(2)),
  warmListingMsMedian: Number(median(warm).toFixed(3)),
  concurrentCallers: 8,
  concurrentMs: Number(concurrentMs.toFixed(2)),
  concurrentListRpcs: concurrentRpcs,
  reconnectMs: Number(reconnectMs.toFixed(1)),
  generationBefore: genBefore,
  generationAfter: genAfter,
  reconnectListRpcs: reconnectRpcs,
  staleToolInvalidated: staleInvalidated,
  staleRecoveryListRpcs: recoveryRpcs,
  cacheStats: stats,
  rssMb: Number(rss.toFixed(1)),
}, null, 2))
