#!/usr/bin/env bun
/**
 * Worker Supervisor integration measurement: 8 bridges, 8 workers, 8 processes.
 * Reports connect/shutdown latency, per-worker RSS, process count and orphans.
 * Machine load is printed with every run; above load 2 the figures are contaminated.
 */
import { execSync } from "child_process"
import { join } from "path"
import { WorkersBridge } from "../src/argus/bridge/mcp-client"
import { PROJECT_ROOT } from "../src/argus/shared/path"

const REAL_WORKER = join(PROJECT_ROOT, "argus-workers", "mcp_server.py")
const PYTHON = process.env.ARGUS_PYTHON || "python3"
const N = 8
function load() { try { return Number(execSync("uptime").toString().match(/load averages?:\s*([\d.]+)/)?.[1] ?? NaN) } catch { return NaN } }
function pidRss(pid: number): number { try { return Number(execSync(`ps -o rss= -p ${pid}`).toString().trim()) / 1024 } catch { return NaN } }
function children(): number[] {
  try { return execSync(`pgrep -P ${process.pid} -f mcp_server.py`).toString().trim().split("\n").filter(Boolean).map(Number) } catch { return [] }
}
const started = load()
process.env.ARGUS_MCP_READY_TIMEOUT_MS ??= "60000"
const baselineChildren = children().length
const bridges: WorkersBridge[] = []
const connectTimes: number[] = []
for (let i = 0; i < N; i++) {
  const b = new WorkersBridge(REAL_WORKER, PYTHON)
  const t = performance.now()
  await b.connect()
  connectTimes.push(performance.now() - t)
  bridges.push(b)
}
const pids = children()
const rss = pids.map(pidRss).filter((n) => Number.isFinite(n)).sort((a, b) => a - b)
const states = bridges.map((b) => b.supervisor.snapshot()[0]?.state)
const shutdownTimes: number[] = []
for (const b of bridges) { const t = performance.now(); await b.disconnect(); shutdownTimes.push(performance.now() - t) }
const orphans = children().length
const ended = load()
const median = (v: number[]) => { const s = [...v].sort((a, b) => a - b); const m = Math.floor(s.length / 2); return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2 }
console.log(JSON.stringify({
  workers: N, loadStart: started, loadEnd: ended, contaminated: started >= 2 || ended >= 2,
  baselineChildren,
  processes: pids.length,
  rssMbMedian: Number(median(rss).toFixed(2)), rssMbTotal: Number(rss.reduce((a, b) => a + b, 0).toFixed(1)),
  connectMsMedian: Number(median(connectTimes).toFixed(1)), connectMsWall: Number(connectTimes.reduce((a, b) => a + b, 0).toFixed(0)),
  shutdownMsMedian: Number(median(shutdownTimes).toFixed(2)),
  orphans, states,
}, null, 2))
