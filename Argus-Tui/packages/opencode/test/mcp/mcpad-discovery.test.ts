/**
 * mcpAD MCP integration: discovery, lifecycle and failure isolation through
 * Argus's real MCP client (no SDK mocks; runs in a clean child process).
 */
import { expect, test } from "bun:test"
import { spawnSync } from "child_process"
import path from "path"
import { isMcpadTool, mcpadToolName } from "../../src/argus/integrations/mcpad"
import { validateMcpadCall } from "../../src/argus/integrations/mcpad-runtime"

const runner = path.join(import.meta.dir, "fixtures", "mcpad-runner.ts")

type Result = {
  status: Record<string, { status: string; error?: string }>
  tools: string[]
  disconnected?: { status?: { status: string }; tools: string[] }
  reconnected?: { status?: { status: string }; tools: string[] }
}

function run(mode: string): Result {
  const proc = spawnSync(process.execPath, ["run", runner, mode], { encoding: "utf8", timeout: 60_000 })
  const line = (proc.stdout ?? "").split("\n").find((l) => l.startsWith("MCPAD_MCP_RESULT "))
  if (!line) throw new Error(`runner produced no result\nstdout:\n${proc.stdout}\nstderr:\n${proc.stderr}`)
  return JSON.parse(line.slice("MCPAD_MCP_RESULT ".length))
}

const MCPAD_TOOLS = ["mcpad_find_users", "mcpad_get_user", "mcpad_whoami"]

test("documented mcpAD tools are discoverable under the mcpad_ prefix", () => {
  const result = run("ok")
  expect(result.status.mcpad?.status).toBe("connected")
  for (const tool of MCPAD_TOOLS) expect(result.tools).toContain(tool)
  // The unrelated server still works alongside it.
  expect(result.status.fixture?.status).toBe("connected")
  expect(result.tools).toContain("fixture_fixture_echo")
}, 90_000)

test("an unknown upstream mcpAD tool is not accepted by Argus governance", () => {
  const result = run("ok")
  expect(result.status.mcpad?.status).toBe("connected")
  // Raw MCP discovery surfaces whatever the upstream server advertises. If the
  // unknown tool is listed, Argus's registry must not recognise it and the
  // mcpAD governance seam must refuse it rather than silently accepting it.
  if (!result.tools.includes("mcpad_new_upstream_tool")) return
  expect(mcpadToolName("mcpad_new_upstream_tool")).toBeUndefined()
  expect(isMcpadTool("mcpad_new_upstream_tool")).toBe(false)
  const decision = validateMcpadCall({
    binding: undefined,
    tool: "mcpad_new_upstream_tool" as any,
    args: {},
  })
  expect(decision.ok).toBe(false)
  if (!decision.ok) expect(decision.error).toContain("not a registered mcpAD tool")
}, 90_000)

test("a missing mcpAD executable is reported failed and does not break other MCP servers", () => {
  const result = run("missing")
  expect(result.status.mcpad?.status).toBe("failed")
  expect(result.tools.some((tool) => tool.startsWith("mcpad_"))).toBe(false)
  expect(result.status.fixture?.status).toBe("connected")
  expect(result.tools).toContain("fixture_fixture_echo")
}, 90_000)

test("a disabled mcpAD entry is reported disabled and exposes no tools", () => {
  const result = run("disabled")
  expect(result.status.mcpad?.status).toBe("disabled")
  expect(result.tools.some((tool) => tool.startsWith("mcpad_"))).toBe(false)
  expect(result.status.fixture?.status).toBe("connected")
}, 90_000)

test("mcpAD tools disappear on disconnect and come back after reconnect", () => {
  const result = run("reconnect")
  expect(result.status.mcpad?.status).toBe("connected")
  expect(result.disconnected?.status?.status).toBe("disabled")
  expect(result.disconnected?.tools?.some((tool) => tool.startsWith("mcpad_"))).toBe(false)
  expect(result.reconnected?.status?.status).toBe("connected")
  for (const tool of MCPAD_TOOLS) expect(result.reconnected?.tools ?? []).toContain(tool)
}, 90_000)
