#!/usr/bin/env bun
/**
 * Worker Supervisor integration measurement: 8 bridges, 8 workers.
 *
 * Reports connect/shutdown latency, per-worker RSS, process count and
 * survivors. Worker PIDs are recorded when spawned and their termination is
 * verified by PID, not only by re-running pgrep. Machine load is printed with
 * every run; `contaminated: null` means the load could not be read (unknown).
 */
import { execSync } from "child_process"
import { join } from "path"
import { WorkersBridge } from "../src/argus/bridge/mcp-client"
import { PROJECT_ROOT } from "../src/argus/shared/path"

const REAL_WORKER = join(PROJECT_ROOT, "argus-workers", "mcp_server.py")
const PYTHON = process.env.ARGUS_PYTHON || "python3"
const N = 8

function load(): number | null {
  try {
    const value = Number(execSync("uptime").toString().match(/load averages?:\s*([\d.]+)/)?.[1])
    return Number.isFinite(value) ? value : null
  } catch {
    return null
  }
}

function childPids(): number[] {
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

function median(values: number[]): number {
  const sorted = [...values].sort((a, b) => a - b)
  const mid = Math.floor(sorted.length / 2)
  return sorted.length % 2 === 0 ? (sorted[mid - 1] + sorted[mid]) / 2 : sorted[mid]
}

const started = load()
process.env.ARGUS_MCP_READY_TIMEOUT_MS ??= "60000"
const preexisting = new Set(childPids())
const spawned = new Set<number>()
const bridges: WorkersBridge[] = []
const connectTimes: number[] = []
const shutdownTimes: number[] = []
let states: Array<string | undefined> = []
let output: Record<string, unknown> = {}
let failure: unknown

try {
  for (let i = 0; i < N; i++) {
    const bridge = new WorkersBridge(REAL_WORKER, PYTHON)
    bridges.push(bridge)
    const t = performance.now()
    await bridge.connect()
    connectTimes.push(performance.now() - t)
    for (const pid of childPids()) if (!preexisting.has(pid)) spawned.add(pid)
  }
  states = bridges.map((b) => b.supervisor.snapshot()[0]?.state)
  const rss = [...spawned].map(rssMb).filter((n): n is number => n !== null)
  const bunRss = process.memoryUsage().rss / (1024 * 1024)

  for (const bridge of bridges) {
    const t = performance.now()
    await bridge.disconnect()
    shutdownTimes.push(performance.now() - t)
  }

  const deadline = Date.now() + 10_000
  while ([...spawned].some((pid) => alive(pid)) && Date.now() < deadline) {
    await new Promise((resolve) => setTimeout(resolve, 100))
  }
  const survivors = [...spawned].filter((pid) => alive(pid))
  const ended = load()

  output = {
    workers: N,
    loadStart: started,
    loadEnd: ended,
    contaminated: started === null || ended === null ? null : started >= 2 || ended >= 2,
    preexistingWorkerPids: [...preexisting],
    spawnedWorkerPids: [...spawned],
    processes: spawned.size,
    rssMbMedian: rss.length > 0 ? Number(median(rss).toFixed(2)) : null,
    rssMbTotal: rss.length > 0 ? Number(rss.reduce((a, b) => a + b, 0).toFixed(1)) : null,
    bunParentRssMb: Number(bunRss.toFixed(1)),
    connectMsMedian: connectTimes.length > 0 ? Number(median(connectTimes).toFixed(1)) : null,
    connectMsWall: Number(connectTimes.reduce((a, b) => a + b, 0).toFixed(0)),
    shutdownMsMedian: shutdownTimes.length > 0 ? Number(median(shutdownTimes).toFixed(2)) : null,
    survivingWorkerPids: survivors,
    orphans: survivors.length,
    states,
  }
} catch (error) {
  failure = error
} finally {
  // Every bridge is disconnected even when a measurement above failed, so a
  // partial run cannot leave workers running.
  for (const bridge of bridges) await bridge.disconnect().catch(() => {})
}

if (failure) {
  console.error("benchmark failed:", failure)
  process.exitCode = 1
}
console.log(JSON.stringify(output, null, 2))
