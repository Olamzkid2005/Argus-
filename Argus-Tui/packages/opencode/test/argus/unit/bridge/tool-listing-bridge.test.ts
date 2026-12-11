import { describe, expect, test } from "bun:test"
import type { ToolDefinition } from "../../../../src/argus/bridge/types"

type Bridge = any

async function makeBridge(options?: { target?: string; engagementId?: string }): Promise<Bridge> {
  const { WorkersBridge } = await import("../../../../src/argus/bridge/mcp-client")
  return new WorkersBridge("/path/to/mcp_server.py", "python3", options) as Bridge
}

function tool(name: string): ToolDefinition {
  return {
    name,
    description: "",
    inputSchema: { type: "object", properties: {}, required: [] },
    capabilities: [],
  }
}

/** A bridge whose list_tools RPC serves `listing` and counts calls. */
function stubListing(bridge: Bridge, listing: ToolDefinition[]) {
  const counts = { list: 0, call: 0 }
  bridge.sendRequest = async (method: string) => {
    if (method === "list_tools") {
      counts.list++
      return { tools: listing }
    }
    if (method === "call_tool") {
      counts.call++
      return { content: [{ type: "text", text: "ok" }], meta: { success: true, duration_ms: 1 } }
    }
    return {}
  }
  return counts
}

describe("WorkersBridge tool-listing cache", () => {
  test("getTools() costs one list_tools across repeated calls", async () => {
    const bridge = await makeBridge()
    const counts = stubListing(bridge, [tool("nmap")])

    await bridge.getTools()
    await bridge.getTools()
    await bridge.getTools()

    expect(counts.list).toBe(1)
    expect(bridge.toolListingCacheStats().hits).toBe(2)
  })

  test("concurrent getTools() calls share one list_tools", async () => {
    const bridge = await makeBridge()
    const counts = stubListing(bridge, [tool("nmap")])

    await Promise.all([bridge.getTools(), bridge.getTools(), bridge.getTools()])

    expect(counts.list).toBe(1)
  })

  test("a new connection generation misses instead of serving the old listing", async () => {
    const bridge = await makeBridge()
    const counts = stubListing(bridge, [tool("nmap")])
    await bridge.getTools()

    // A reconnect (spawn) bumps the generation.
    bridge._connectionGeneration++
    await bridge.getTools()

    expect(counts.list).toBe(2)
  })

  test("refresh bypasses the entry and replaces it", async () => {
    const bridge = await makeBridge()
    const counts = stubListing(bridge, [tool("nmap")])
    await bridge.getTools()
    const refreshed = await bridge.getTools({ refresh: true })
    expect(counts.list).toBe(2)
    expect(refreshed.map((t: ToolDefinition) => t.name)).toEqual(["nmap"])
  })

  test("engagements do not share listings", async () => {
    const first = await makeBridge({ engagementId: "eng-1" })
    const second = await makeBridge({ engagementId: "eng-2" })
    stubListing(first, [tool("scoped-1")])
    stubListing(second, [tool("scoped-2")])

    const one = await first.getTools()
    const two = await second.getTools()

    expect(one.map((t: ToolDefinition) => t.name)).toEqual(["scoped-1"])
    expect(two.map((t: ToolDefinition) => t.name)).toEqual(["scoped-2"])
  })

  test("disconnect invalidates the listing", async () => {
    const bridge = await makeBridge()
    stubListing(bridge, [tool("nmap")])
    await bridge.getTools()
    expect(bridge.toolListingCacheStats().entries).toBe(1)

    bridge.supervisor.shutdown = async () => {}
    bridge.supervisor.cancel = () => {}
    bridge.cleanup = () => {}
    await bridge.disconnect()

    // disconnect() bumps the generation, so the old entry can never be served
    // again even though it is still stored until the LRU evicts it.
    expect(bridge.toolListingCacheStats().hits).toBe(0)
    const counts = stubListing(bridge, [tool("nmap")])
    await bridge.getTools()
    expect(counts.list).toBe(1)
  })

  test("an unknown-tool error invalidates the listing and is not replayed", async () => {
    const bridge = await makeBridge()
    let listCalls = 0
    let callCalls = 0
    bridge.sendRequest = async (method: string) => {
      if (method === "list_tools") {
        listCalls++
        // The worker still lists `ghost` (stale listing) but rejects it on call.
        return { tools: [tool("nmap"), tool("ghost")] }
      }
      callCalls++
      throw new Error("Unknown tool: ghost")
    }
    await bridge.getTools()

    await expect(bridge.callTool("ghost", {})).rejects.toThrow("Unknown tool")
    // The stale entry was dropped, and the call was attempted exactly once.
    expect(bridge.toolListingCacheStats().entries).toBe(0)
    expect(callCalls).toBe(1)
    // Next invocation refetches.
    await bridge.getTools()
    expect(listCalls).toBe(2)
  })

  test("a cache hit never authorizes: the live worker still executes the call", async () => {
    const bridge = await makeBridge()
    const counts = stubListing(bridge, [tool("nmap")])
    await bridge.getTools()

    const result = await bridge.callTool("nmap", {})
    expect(result.success).toBe(true)
    // The tool call still went to the worker; the cache only skipped listing.
    expect(counts.call).toBe(1)
  })

  test("revalidation rejects a tool absent from the listing after one refresh", async () => {
    const bridge = await makeBridge()
    stubListing(bridge, [tool("nmap")])
    await bridge.getTools()

    let listCalls = 0
    bridge.sendRequest = async (method: string) => {
      if (method === "list_tools") {
        listCalls++
        return { tools: [tool("nmap")] }
      }
      throw new Error("should not reach the worker")
    }
    await expect(bridge.callTool("ghost", {})).rejects.toThrow("is not in the current MCP listing")
    // Exactly one bounded refresh: the tool is checked against a live listing,
    // and the call never reaches the worker.
    expect(listCalls).toBe(1)
  })

  test("a tool that disappeared from the listing is caught by the worker's error, not by a per-call refresh", async () => {
    const bridge = await makeBridge()
    let callCalls = 0
    bridge.sendRequest = async (method: string) => {
      if (method === "list_tools") return { tools: [tool("nmap")] }
      callCalls++
      throw new Error("Unknown tool: nmap")
    }
    await bridge.getTools()

    // The cached listing still contains nmap, so the call goes to the worker,
    // which is the authority. Its unknown-tool answer invalidates the entry.
    await expect(bridge.callTool("nmap", {})).rejects.toThrow("Unknown tool")
    expect(callCalls).toBe(1)
    expect(bridge.toolListingCacheStats().entries).toBe(0)
  })

  test("revalidation lets a tool published since the listing through", async () => {
    const bridge = await makeBridge()
    stubListing(bridge, [tool("nmap")])
    await bridge.getTools()

    // A new tool appeared; the refresh in revalidation finds it.
    const counts = stubListing(bridge, [tool("nmap"), tool("nuclei")])
    const result = await bridge.callTool("nuclei", {})
    expect(result.success).toBe(true)
    expect(counts.call).toBe(1)
  })

  test("before the first listing nothing is rejected", async () => {
    const bridge = await makeBridge()
    const counts = stubListing(bridge, [tool("nmap")])
    // No getTools() yet: the worker stays authoritative.
    const result = await bridge.callTool("nmap", {})
    expect(result.success).toBe(true)
    expect(counts.call).toBe(1)
  })

  test("failure propagates when tools were never fetched", async () => {
    const bridge = await makeBridge()
    bridge.sendRequest = async () => { throw new Error("worker down") }
    await expect(bridge.getTools()).rejects.toThrow("MCP worker tools never successfully fetched")
  })

  test("a failed refresh falls back to the last known listing", async () => {
    const bridge = await makeBridge()
    stubListing(bridge, [tool("nmap")])
    await bridge.getTools()

    bridge.sendRequest = async () => { throw new Error("worker down") }
    bridge._toolListingCache.invalidate(bridge.toolListingCacheKey())
    const tools = await bridge.getTools()
    expect(tools.map((t: ToolDefinition) => t.name)).toEqual(["nmap"])
  })
})
