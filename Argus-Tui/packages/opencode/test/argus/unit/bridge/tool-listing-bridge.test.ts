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

  test("disconnect invalidates the entry of the generation that was live", async () => {
    const bridge = await makeBridge()
    stubListing(bridge, [tool("nmap")])
    await bridge.getTools()
    const oldKey = bridge.toolListingCacheKey()
    expect(bridge._toolListingCache.get(oldKey)).toBeDefined()

    bridge.supervisor.shutdown = async () => {}
    bridge.supervisor.cancel = () => {}
    bridge.cleanup = () => {}
    await bridge.disconnect()

    // The old generation's entry is gone, not merely bypassed by a new key.
    expect(bridge._toolListingCache.get(oldKey)).toBeUndefined()
    const counts = stubListing(bridge, [tool("nmap")])
    await bridge.getTools()
    expect(counts.list).toBe(1)
  })

  test("an unknown-tool error result invalidates the listing and is not replayed", async () => {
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
      // The real Python shape: an ordinary result with isError: true.
      return { content: [{ type: "text", text: "Unknown tool: ghost" }], isError: true, meta: { tool: "ghost", success: false } }
    }
    await bridge.getTools()

    const result = await bridge.callTool("ghost", {})
    expect(result.success).toBe(false)
    expect(result.error).toBe("Unknown tool: ghost")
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
      return { content: [{ type: "text", text: "Unknown tool: nmap" }], isError: true, meta: { tool: "nmap", success: false } }
    }
    await bridge.getTools()

    // The cached listing still contains nmap, so the call goes to the worker,
    // which is the authority. Its unknown-tool answer invalidates the entry.
    const result = await bridge.callTool("nmap", {})
    expect(result.success).toBe(false)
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

  test("ordinary listing access falls back to the last listing and marks it stale", async () => {
    const bridge = await makeBridge()
    stubListing(bridge, [tool("nmap")])
    await bridge.getTools()

    bridge.sendRequest = async () => { throw new Error("worker down") }
    bridge.invalidateToolListing()
    const tools = await bridge.getTools()

    expect(tools.map((t: ToolDefinition) => t.name)).toEqual(["nmap"])
    expect(bridge.listingStale()).toBe(true)
    expect(bridge.listingError()).toContain("worker down")

    // A successful access clears the staleness marker.
    stubListing(bridge, [tool("nmap")])
    await bridge.getTools({ refresh: true })
    expect(bridge.listingStale()).toBe(false)
  })

  test("an explicit refresh throws instead of returning the stale listing", async () => {
    const bridge = await makeBridge()
    stubListing(bridge, [tool("nmap")])
    await bridge.getTools()

    bridge.sendRequest = async () => { throw new Error("worker down") }
    await expect(bridge.getTools({ refresh: true })).rejects.toThrow("worker down")
    // The old listing is still there for ordinary access, marked stale.
    expect(bridge.listingStale()).toBe(true)
  })

  test("detectDrift() propagates a failed refresh instead of reporting a stale listing", async () => {
    const bridge = await makeBridge()
    stubListing(bridge, [tool("nmap")])
    await bridge.getTools()

    bridge.sendRequest = async () => { throw new Error("worker down") }
    await expect(bridge.detectDrift()).rejects.toThrow("worker down")
  })

  test("the real MCP unknown-tool result invalidates the listing and forces a refresh next time", async () => {
    const bridge = await makeBridge()
    const counts = { list: 0, call: 0 }
    // Shape produced by MCPToolResult(success=False, error=...).to_dict():
    // a normal result with isError: true and the error text as content.
    bridge.sendRequest = async (method: string) => {
      if (method === "list_tools") {
        counts.list++
        return { tools: [tool("ghost")] }
      }
      counts.call++
      return {
        content: [{ type: "text", text: "Unknown tool: ghost" }],
        isError: true,
        meta: { tool: "ghost", duration_ms: 0, success: false },
      }
    }
    await bridge.getTools()

    const first = await bridge.callTool("ghost", {})
    expect(first.success).toBe(false)
    expect(first.error).toBe("Unknown tool: ghost")
    expect(counts.call).toBe(1) // not replayed

    // Second invocation refreshes the listing before relying on it.
    bridge.sendRequest = async (method: string) => {
      if (method === "list_tools") {
        counts.list++
        return { tools: [tool("nmap")] }
      }
      counts.call++
      return { content: [{ type: "text", text: "ok" }], meta: { success: true, duration_ms: 1 } }
    }
    await expect(bridge.callTool("ghost", {})).rejects.toThrow("is not in the current MCP listing")
    expect(counts.list).toBe(2)
  })

  test("a failed refresh after an unknown-tool answer keeps the refresh pending", async () => {
    const bridge = await makeBridge()
    // Cached listing does not contain the tool, and refresh is required.
    bridge._mcpToolsCache = [tool("nmap")]
    bridge._toolsEverFetched = true
    bridge._listingRefreshRequired = true
    let listAttempts = 0
    bridge.sendRequest = async (method: string) => {
      if (method === "list_tools") {
        listAttempts++
        throw new Error("worker down")
      }
      return { content: [{ type: "text", text: "ok" }], meta: { success: true, duration_ms: 1 } }
    }

    // The refresh fails, so the call is not rejected on a stale listing...
    await bridge.callTool("ghost", {})
    expect(listAttempts).toBe(1)
    // ...and the refresh stays pending for the next invocation.
    await bridge.callTool("ghost", {})
    expect(listAttempts).toBe(2)
  })

  test("an unrelated tool failure does not invalidate the listing", async () => {
    const bridge = await makeBridge()
    const counts = { list: 0 }
    bridge.sendRequest = async (method: string) => {
      if (method === "list_tools") {
        counts.list++
        return { tools: [tool("nmap")] }
      }
      return {
        content: [{ type: "text", text: "nmap: command timed out after 60s" }],
        isError: true,
        meta: { tool: "nmap", success: false },
      }
    }
    await bridge.getTools()
    const result = await bridge.callTool("nmap", {})
    expect(result.success).toBe(false)
    // Still cached: a generic failure says nothing about the tool inventory.
    await bridge.getTools()
    expect(counts.list).toBe(1)
  })
})
