/**
 * Runs Argus's real MCP client in a clean process against a Radiochron-shaped
 * fixture server, printing status/tools as JSON. Uses a child process because
 * sibling MCP tests replace the SDK client with a mock via `mock.module`.
 */
import { Effect, Layer } from "effect"
import fs from "fs"
import os from "os"
import path from "path"
import { Global } from "@opencode-ai/core/global"
import type { InstanceContext } from "../../../src/project/instance-context"
import { MCP } from "../../../src/mcp/index"
import { InstanceRef } from "../../../src/effect/instance-ref"

const mode = process.argv[2] ?? "ok"
const radiochronFixture = path.join(import.meta.dir, "radiochron-server.ts")
const echoFixture = path.join(import.meta.dir, "stdio-server.ts")
const dir = fs.mkdtempSync(path.join(os.tmpdir(), "argus-radiochron-mcp-"))

const config: Record<string, unknown> = { $schema: "https://opencode.ai/config.json" }
if (mode === "missing") {
  config.mcp = {
    radiochron: { type: "local", command: ["definitely-not-a-radiochron-binary-argus"] },
    fixture: { type: "local", command: [process.execPath, "run", echoFixture] },
  }
} else if (mode === "disabled") {
  config.mcp = {
    radiochron: { type: "local", command: [process.execPath, "run", radiochronFixture], enabled: false },
    fixture: { type: "local", command: [process.execPath, "run", echoFixture] },
  }
} else {
  config.mcp = {
    radiochron: { type: "local", command: [process.execPath, "run", radiochronFixture] },
    fixture: { type: "local", command: [process.execPath, "run", echoFixture] },
  }
}
fs.writeFileSync(path.join(dir, "opencode.jsonc"), JSON.stringify(config))
;(Global.Path as { config: string }).config = dir

const ctx = { directory: dir, worktree: dir, project: { id: "probe" } } as unknown as InstanceContext

const program = Effect.gen(function* () {
  const mcp = yield* MCP.Service
  const status = yield* mcp.status()
  const tools = Object.keys(yield* mcp.tools())
  const out: Record<string, unknown> = { status, tools }
  if (mode === "reconnect") {
    yield* mcp.disconnect("radiochron")
    out.disconnected = {
      status: (yield* mcp.status()).radiochron,
      tools: Object.keys(yield* mcp.tools()),
    }
    yield* mcp.connect("radiochron")
    out.reconnected = {
      status: (yield* mcp.status()).radiochron,
      tools: Object.keys(yield* mcp.tools()),
    }
  }
  return out
})

Effect.runPromise(program.pipe(Effect.provide(MCP.defaultLayer.pipe(Layer.provideMerge(Layer.succeed(InstanceRef, ctx))))) as never)
  .then((result) => {
    process.stdout.write("RADIOCHRON_MCP_RESULT " + JSON.stringify(result) + "\n")
    fs.rmSync(dir, { recursive: true, force: true })
    process.exit(0)
  })
  .catch((error) => {
    process.stderr.write(String(error) + "\n")
    fs.rmSync(dir, { recursive: true, force: true })
    process.exit(1)
  })
