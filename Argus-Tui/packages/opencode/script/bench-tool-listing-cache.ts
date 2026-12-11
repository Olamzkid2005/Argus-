#!/usr/bin/env bun
/**
 * MCP tool-listing cache benchmark.
 *
 * Measures the cost of `getTools()` against the REAL Python MCP worker: how
 * many actual `list_tools` RPCs are issued (cache misses minus coalesced
 * callers), their latency, and the hit/coalesced split for cold misses, warm
 * hits, concurrent requests, invalidation, reconnection and stale-tool
 * recovery. The pre-cache behaviour is one RPC per call, which is exactly the
 * uncached miss count here.
 *
 * Usage: bun run script/bench-tool-listing-cache.ts
 *
 * Machine load is printed with every run, and `contaminated: null` means the
 * load could not be read at all (unknown, not clean).
 */
import { execSync } from "child_process"
import { join } from "path"
import { WorkersBridge } from "../src/argus/bridge/mcp-client"
import { PROJECT_ROOT } from "../src/argus/shared/path"

const REAL_WORKER = join(PROJECT_ROOT, "argus-workers", "mcp_server.py")
const PYTHON = process.env.ARGUS_PYTHON || "python3"
const RUNS = Number(process.env.ARGUS_BENCH_RUNS ?? 5)

function loadAverage(): number | null {
  try {
    const value = Number(execSync("uptime").toString().match(/load averages?:\s*([\d.]+)/)?.[1])
    return Number.isFinite(value) ? value : null
  } catch {
    return null
  }
}

/** null when unknown: an unreadable load is never reported as clean. */
function contaminated(start: number | null, end: number | null): boolean | null {
  if (start === null || end === null) return null
  return start >= 2 || end >= 2
}

function median(values: number[]): number {
  const sorted = [...values].sort((a, b) => a - b)
  const mid = Math.floor(sorted.length / 2)
  return sorted.length % 2 === 0 ? (sorted[mid - 1] + sorted[mid]) / 2 : sorted[mid]
}

function workerPids(): number[] {
  try {
    return execSync(`pgrep -P ${process.pid} -f mcp_server.py`).toString().trim().split("\n").filter(Boolean).map(Number)
  } catch {
    return []
  }
}

function rssMb(pid: number): number | null {
  try {
    return Number(execSync(`ps -o rss= -p ${pid}`).toString().trim()) / 1024
  } catch {
    return null
  }
}

function alive(pid: number): boolean {
  try {
    process.kill(pid, 0)
    return true
  } catch {
    return false
  }
}

const started = loadAverage()
process.env.ARGUS_MCP_READY_TIMEOUT_MS ??= "60000"

const preexisting = new Set(workerPids())
const spawned = new Set<number>()
const bridges: WorkersBridge[] = []
let output: Record<string, unknown> = {}
let failure: unknown

try {
  const bridge = new WorkersBridge(REAL_WORKER, PYTHON)
  bridges.push(bridge)
  const tConnect = performance.now()
  await bridge.connect()
  const connectMs = performance.now() - tConnect
  for (const pid of workerPids()) if (!preexisting.has(pid)) spawned.add(pid)
  const tools = await bridge.getTools()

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
  await bridge.getTools()
  const genBefore = (bridge as any)._connectionGeneration
  const missesBeforeReconnect = misses()
  const tReconnect = performance.now()
  await bridge.disconnect()
  await bridge.connect()
  for (const pid of workerPids()) if (!preexisting.has(pid)) spawned.add(pid)
  const reconnectMs = performance.now() - tReconnect
  await bridge.getTools()
  const reconnectRpcs = misses() - missesBeforeReconnect
  const genAfter = (bridge as any)._connectionGeneration

  // Stale-tool recovery: the worker answers "Unknown tool" for a name the
  // cached listing still contains; the entry is invalidated and the next
  // invocation refreshes it.
  const staleTarget = tools[0]?.name ?? "nmap"
  ;(bridge as any)._mcpToolsCache = [{ name: staleTarget }]
  ;(bridge as any)._toolsEverFetched = true
  const originalImpl = (bridge as any).sendRequest
  ;(bridge as any).sendRequest = async (method: string) => {
    if (method === "list_tools") return { tools: [{ name: staleTarget }] }
    return { content: [{ type: "text", text: `Unknown tool: ${staleTarget}` }], isError: true, meta: { success: false } }
  }
  await bridge.callTool(staleTarget, {}).catch(() => {})
  const staleInvalidated =
    (bridge as any)._toolListingCache.get((bridge as any).toolListingCacheKey()) === undefined
  ;(bridge as any).sendRequest = originalImpl
  const missesBeforeRecovery = misses()
  await bridge.getTools()
  const recoveryRpcs = misses() - missesBeforeRecovery

  const stats = bridge.toolListingCacheStats()
  const pythonRss = workerPids().map(rssMb).filter((n): n is number => n !== null)
  const bunRss = process.memoryUsage().rss / (1024 * 1024)

  output = {
    toolCount: tools.length,
    runs: RUNS,
    loadStart: started,
    loadEnd: loadAverage(),
    contaminated: contaminated(started, loadAverage()),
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
    // Memory is reported per process class: the cache lives in Bun, the tools
    // in Python. Neither figure is "cache-only" memory.
    bunParentRssMb: Number(bunRss.toFixed(1)),
    pythonWorkerRssMb: pythonRss.map((n) => Number(n.toFixed(1))),
  }
} catch (error) {
  failure = error
} finally {
  // Every spawned bridge is disconnected, and every recorded worker PID is
  // verified dead, even when a measurement above failed.
  for (const bridge of bridges) await bridge.disconnect().catch(() => {})
  const deadline = Date.now() + 10_000
  while ([...spawned].some((pid) => alive(pid)) && Date.now() < deadline) {
    await new Promise((resolve) => setTimeout(resolve, 100))
  }
  const survivors = [...spawned].filter((pid) => alive(pid))
  output.spawnedWorkerPids = [...spawned]
  output.preexistingWorkerPids = [...preexisting]
  output.survivingWorkerPids = survivors
}

if (failure) {
  console.error("benchmark failed:", failure)
  process.exitCode = 1
}
console.log(JSON.stringify(output, null, 2))
