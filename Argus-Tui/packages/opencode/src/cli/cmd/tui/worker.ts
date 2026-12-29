import { Installation } from "@/installation"
import { Server } from "@/server/server"
import * as Log from "@opencode-ai/core/util/log"
import { InstanceRuntime } from "@/project/instance-runtime"
import { Rpc } from "@/util/rpc"
import { upgrade } from "@/cli/upgrade"
import { Config } from "@/config/config"
import { GlobalBus } from "@/bus/global"
import { ServerAuth } from "@/server/auth"
import { writeHeapSnapshot } from "node:v8"
import { Heap } from "@/cli/heap"
import { AppRuntime } from "@/effect/app-runtime"
import { ensureProcessMetadata } from "@opencode-ai/core/util/opencode-process"
import { Effect } from "effect"
import { disposeAllInstancesAndEmitGlobalDisposed } from "@/server/global-lifecycle"
import { reportInternalFailure, shutdownSelfMaintenance } from "@/argus/self-maintenance"
import { installProductionRepairRunner } from "@/argus/repair/production-runner"

ensureProcessMetadata("worker")

// Milestone 5: the TUI worker runs sessions and tools, so the repair runner
// must be registered in this process too (not only in the parent CLI).
try {
  installProductionRepairRunner()
} catch {
  // Registration is cheap and must not stop the worker; a repair will report
  // "runner unavailable" instead of silently pretending to succeed.
}

const selfMaintenanceExitHook = Symbol.for("@argus/self-maintenance/exit-hook")
const exitHookFlags = process as unknown as Record<symbol, boolean>
if (!exitHookFlags[selfMaintenanceExitHook]) {
  exitHookFlags[selfMaintenanceExitHook] = true
  process.once("exit", () => {
    try {
      shutdownSelfMaintenance()
    } catch {
      // Best-effort during process exit.
    }
  })
}

await Log.init({
  print: process.argv.includes("--print-logs"),
  dev: Installation.isLocal(),
  level: (() => {
    const env = (process.env["ARGUS_LOG_LEVEL"] ?? process.env["OPENCODE_LOG_LEVEL"] ?? "").toUpperCase()
    if (env === "DEBUG" || env === "INFO" || env === "WARN" || env === "ERROR") return env as Log.Level
    if (Installation.isLocal()) return "DEBUG"
    return "INFO"
  })(),
})

Heap.start()

function fatal(kind: string, e: unknown) {
  Log.Default.error(kind, {
    e: e instanceof Error ? e.message : e,
    stack: e instanceof Error ? e.stack : undefined,
  })
  try {
    reportInternalFailure({ component: "argus.process.worker", error: e, operation: kind })
  } catch {
    /* never let reporting change fatal handling */
  }
  void Log.dumpCrash(e, { kind: `worker-${kind}` }).finally(() => void Log.flush())
}

process.on("unhandledRejection", (e) => fatal("rejection", e))
process.on("uncaughtException", (e) => fatal("exception", e))

// Subscribe to global events and forward them via RPC
GlobalBus.on("event", (event) => {
  Rpc.emit("global.event", event)
})

let server: Awaited<ReturnType<typeof Server.listen>> | undefined

export const rpc = {
  async fetch(input: { url: string; method: string; headers: Record<string, string>; body?: string }) {
    const headers = { ...input.headers }
    const auth = ServerAuth.header()
    if (auth && !headers["authorization"] && !headers["Authorization"]) {
      headers["Authorization"] = auth
    }
    const request = new Request(input.url, {
      method: input.method,
      headers,
      body: input.body,
    })
    const response = await Server.Default().app.fetch(request)
    const body = await response.text()
    return {
      status: response.status,
      headers: Object.fromEntries(response.headers.entries()),
      body,
    }
  },
  snapshot() {
    const result = writeHeapSnapshot("server.heapsnapshot")
    return result
  },
  async server(input: { port: number; hostname: string; mdns?: boolean; cors?: string[] }) {
    if (server) await server.stop(true)
    server = await Server.listen(input)
    return { url: server.url.toString() }
  },
  async checkUpgrade(input: { directory: string }) {
    await InstanceRuntime.load({ directory: input.directory })
    await upgrade().catch(() => {})
  },
  async reload() {
    await AppRuntime.runPromise(
      Effect.gen(function* () {
        const cfg = yield* Config.Service
        yield* cfg.invalidate()
        yield* disposeAllInstancesAndEmitGlobalDisposed({ swallowErrors: true })
      }),
    )
  },
  async shutdown() {
    Log.Default.info("worker shutting down")

    await InstanceRuntime.disposeAllInstances()
    if (server) await server.stop(true)
    // The parent terminates this worker as soon as the call returns, so the
    // worker's own buffered lines must reach disk before that happens.
    await Log.flush().catch(() => {})
  },
}

Rpc.listen(rpc)
