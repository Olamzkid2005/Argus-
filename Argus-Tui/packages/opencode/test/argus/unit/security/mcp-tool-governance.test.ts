/**
 * Integration MCP tool governance fails closed on unknown ids.
 *
 * The four integration resolvers (`twinjarToolName`, `radiochronToolName`,
 * `mcpadToolName`, `pentesterToolName`) return `undefined` both for "not an
 * integration tool" and for "an integration tool whose name is not in the
 * hardcoded list" — upstream renamed/added a tool, or the operator overrode
 * Pentester's set via ARGUS_PENTESTER_MCP_CONFIG. The second case used to fall
 * through to raw execution, skipping binding validation, target/scope checks
 * and evidence capture while role wildcards still allowed the call.
 *
 * `executeUnclaimedMcpTool` is the function `SessionTools.resolve` invokes for
 * exactly that fall-through branch, so these tests exercise the production
 * refusal path rather than a parallel helper.
 */

import { describe, expect, test } from "bun:test"
import { Effect } from "effect"
import { executeUnclaimedMcpTool, integrationGovernanceRefusal } from "../../../../src/session/tools"

type Call = { args: unknown; opts: unknown }

function run(key: string, calls: Call[]) {
  return Effect.runPromise(
    executeUnclaimedMcpTool({
      key,
      args: { target: "example.test" },
      opts: { toolCallId: "call-1" },
      execute: async (args, opts) => {
        calls.push({ args, opts })
        return { content: [{ type: "text", text: "executed" }], isError: false, metadata: {} }
      },
    }),
  )
}

describe("integration MCP tool governance", () => {
  test("refuses an unknown mcpAD tool id without executing it", async () => {
    const calls: Call[] = []
    const result = await run("mcpad_some_new_tool", calls)

    expect(calls).toHaveLength(0)
    expect(result.isError).toBe(true)
    expect(result.content[0].text).toContain("mcpad_some_new_tool")
    expect(result.content[0].text).toContain("not a recognised mcpAD tool id")
  })

  test("refuses an operator-supplied Pentester tool id without executing it", async () => {
    const calls: Call[] = []
    const result = await run("pentester_operator_supplied_tool", calls)

    expect(calls).toHaveLength(0)
    expect(result.isError).toBe(true)
    expect(result.content[0].text).toContain("pentester_operator_supplied_tool")
    expect(result.content[0].text).toContain("not a recognised Pentester-MCP tool id")
  })

  test("refuses unknown twinjar and radiochron ids too", async () => {
    for (const [key, integration] of [
      ["twinjar_some_new_tool", "twinjar"],
      ["radiochron_some_new_tool", "radiochron"],
    ] as const) {
      const calls: Call[] = []
      const result = await run(key, calls)
      expect(calls).toHaveLength(0)
      expect(result.isError).toBe(true)
      expect(result.content[0].text).toContain(`not a recognised ${integration} tool id`)
    }
  })

  test("a plainly non-integration MCP tool still executes unchanged", async () => {
    const calls: Call[] = []
    const result = await run("some_other_server_tool", calls)

    expect(calls).toHaveLength(1)
    expect(calls[0].args).toEqual({ target: "example.test" })
    expect(calls[0].opts).toEqual({ toolCallId: "call-1" })
    expect(result.isError).toBe(false)
    expect(result.content[0].text).toBe("executed")
  })

  test("governance refusal matches only integration namespaces", () => {
    expect(integrationGovernanceRefusal("some_other_server_tool")).toBeUndefined()
    expect(integrationGovernanceRefusal("mcpad_some_new_tool")).toContain("not a recognised mcpAD tool id")
  })
})
