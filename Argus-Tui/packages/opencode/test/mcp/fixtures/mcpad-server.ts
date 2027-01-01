/**
 * Minimal mcpAD-shaped stdio MCP server fixture: exposes a documented subset of
 * mcpAD read tools plus one unknown upstream tool so Argus's MCP discovery can
 * be tested without installing or running the real mcpad package or an AD server.
 */
import { Server } from "@modelcontextprotocol/sdk/server/index.js"
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js"
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js"

const server = new Server({ name: "mcpad-fixture", version: "0.0.0" }, { capabilities: { tools: {} } })

const tools = [
  { name: "find_users", description: "Find AD users", inputSchema: { type: "object", properties: {} } },
  { name: "get_user", description: "Read one AD user", inputSchema: { type: "object", properties: {} } },
  { name: "whoami", description: "Show the bound AD identity", inputSchema: { type: "object", properties: {} } },
  {
    name: "new_upstream_tool",
    description: "Unknown upstream tool not registered in Argus",
    inputSchema: { type: "object", properties: {} },
  },
]

server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools }))

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const text =
    request.params.name === "whoami"
      ? JSON.stringify({ authzid: "fixture" })
      : request.params.name === "find_users"
        ? JSON.stringify({ users: [] })
        : "fixture response"
  return { content: [{ type: "text" as const, text }] }
})

await server.connect(new StdioServerTransport())
