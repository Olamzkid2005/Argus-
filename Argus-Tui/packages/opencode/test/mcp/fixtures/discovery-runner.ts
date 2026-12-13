/**
 * Runs Argus's real MCP client in a clean process and prints what it discovered.
 *
 * The discovery test spawns this instead of connecting in-process because sibling
 * test files replace `@modelcontextprotocol/sdk/client/index.js` with a mock via
 * `mock.module`, and those mocks leak across files in a single bun test run.
 *
 * Writes a global config using the nested `mcp.servers` shape, then reports the
 * status and advertised tool names as JSON on stdout.
 */
import { Effect, Layer } from "effect"
import fs from "fs"
import os from "os"
import path from "path"
import { Global } from "@opencode-ai/core/global"
import type { InstanceContext } from "../../../src/project/instance-context"
import { MCP } from "../../../src/mcp/index"
import { InstanceRef } from "../../../src/effect/instance-ref"

const fixture = path.join(import.meta.dir, "stdio-server.ts")
const dir = fs.mkdtempSync(path.join(os.tmpdir(), "argus-mcp-discovery-"))
fs.writeFileSync(
  path.join(dir, "opencode.jsonc"),
  JSON.stringify({
    $schema: "https://opencode.ai/config.json",
    mcp: { servers: { fixture: { type: "local", command: [process.execPath, "run", fixture] } } },
  }),
)
;(Global.Path as { config: string }).config = dir

// Only the fields the MCP layer reads are needed here; the rest of InstanceContext
// (project time, sandboxes) is irrelevant to a discovery probe.
const ctx = { directory: dir, worktree: dir, project: { id: "probe" } } as unknown as InstanceContext

const program = Effect.gen(function* () {
  const mcp = yield* MCP.Service
  const status = yield* mcp.status()
  const tools = yield* mcp.tools()
  return { status, tools: Object.keys(tools) }
})

Effect.runPromise(program.pipe(Effect.provide(MCP.defaultLayer.pipe(Layer.provideMerge(Layer.succeed(InstanceRef, ctx))))) as never)
  .then((result) => {
    process.stdout.write("DISCOVERY_RESULT " + JSON.stringify(result) + "\n")
    fs.rmSync(dir, { recursive: true, force: true })
    process.exit(0)
  })
  .catch((error) => {
    process.stderr.write(String(error) + "\n")
    process.exit(1)
  })
