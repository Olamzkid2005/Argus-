/**
 * Radiochron MCP integration: discovery, lifecycle and failure isolation through
 * Argus's real MCP client (no SDK mocks; runs in a clean child process).
 */
import { expect, test } from "bun:test"
import { spawnSync } from "child_process"
import path from "path"
import { radiochronPortableToolIds } from "../../src/argus/integrations/radiochron"

const runner = path.join(import.meta.dir, "fixtures", "radiochron-runner.ts")

type Result = {
  status: Record<string, { status: string; error?: string }>
  tools: string[]
  disconnected?: { status?: { status: string }; tools: string[] }
  reconnected?: { status?: { status: string }; tools: string[] }
}

function run(mode: string): Result {
  const proc = spawnSync(process.execPath, ["run", runner, mode], { encoding: "utf8", timeout: 60_000 })
  const line = (proc.stdout ?? "").split("\n").find((l) => l.startsWith("RADIOCHRON_MCP_RESULT "))
  if (!line) throw new Error(`runner produced no result\nstdout:\n${proc.stdout}\nstderr:\n${proc.stderr}`)
  return JSON.parse(line.slice("RADIOCHRON_MCP_RESULT ".length))
}

const RADIOCHRON_TOOLS = radiochronPortableToolIds()

test("all 17 portable Radiochron tools are discoverable when the server is connected", () => {
  const result = run("ok")
  expect(result.status.radiochron?.status).toBe("connected")
  for (const tool of RADIOCHRON_TOOLS) expect(result.tools).toContain(tool)
  // The unrelated server still works alongside it.
  expect(result.status.fixture?.status).toBe("connected")
  expect(result.tools).toContain("fixture_fixture_echo")
}, 90_000)

test("a missing Radiochron executable is reported failed and does not break other MCP servers", () => {
  const result = run("missing")
  expect(result.status.radiochron?.status).toBe("failed")
  expect(result.tools.some((tool) => tool.startsWith("radiochron_"))).toBe(false)
  expect(result.status.fixture?.status).toBe("connected")
  expect(result.tools).toContain("fixture_fixture_echo")
}, 90_000)

test("a disabled Radiochron entry is reported disabled and exposes no tools", () => {
  const result = run("disabled")
  expect(result.status.radiochron?.status).toBe("disabled")
  expect(result.tools.some((tool) => tool.startsWith("radiochron_"))).toBe(false)
  expect(result.status.fixture?.status).toBe("connected")
}, 90_000)

test("Radiochron tools disappear on disconnect and come back after reconnect", () => {
  const result = run("reconnect")
  expect(result.status.radiochron?.status).toBe("connected")
  expect(result.disconnected?.status?.status).toBe("disabled")
  expect(result.disconnected?.tools?.some((tool) => tool.startsWith("radiochron_"))).toBe(false)
  expect(result.reconnected?.status?.status).toBe("connected")
  for (const tool of RADIOCHRON_TOOLS) expect(result.reconnected?.tools ?? []).toContain(tool)
}, 90_000)
