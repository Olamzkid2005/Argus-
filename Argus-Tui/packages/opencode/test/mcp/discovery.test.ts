import { expect, test } from "bun:test"
import { spawnSync } from "child_process"
import path from "path"

// Regression test for the mcp.servers compatibility shim travelling all the way
// through Argus's own MCP client: a server declared in the nested shape must be
// connected and its advertised tools must be discovered, exactly as if it had
// been declared directly under `mcp`.
//
// The connection runs in a child process (see fixtures/discovery-runner.ts)
// because other files in test/mcp replace the MCP client module with a mock via
// `mock.module`, and those mocks leak across files within one bun test run.

const runner = path.join(import.meta.dir, "fixtures", "discovery-runner.ts")

function discover(): { status: Record<string, { status: string }>; tools: string[] } {
  const proc = spawnSync(process.execPath, ["run", runner], { encoding: "utf8", timeout: 60_000 })
  const line = (proc.stdout ?? "").split("\n").find((l) => l.startsWith("DISCOVERY_RESULT "))
  if (!line) throw new Error(`runner produced no result\nstdout:\n${proc.stdout}\nstderr:\n${proc.stderr}`)
  return JSON.parse(line.slice("DISCOVERY_RESULT ".length))
}

test("discovers a server declared under mcp.servers through the real MCP client", () => {
  const result = discover()
  expect(result.status.fixture?.status).toBe("connected")
  expect(result.tools).toContain("fixture_fixture_echo")
}, 90_000)
