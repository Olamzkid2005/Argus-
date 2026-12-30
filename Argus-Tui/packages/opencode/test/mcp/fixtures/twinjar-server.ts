/**
 * Minimal Twinjar-shaped stdio MCP server fixture: exposes the six documented
 * Twinjar tools so Argus's MCP discovery and lifecycle can be tested without
 * installing or running the real Twinjar package.
 */
import { Server } from "@modelcontextprotocol/sdk/server/index.js"
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js"
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js"

const server = new Server({ name: "twinjar-fixture", version: "0.0.0" }, { capabilities: { tools: {} } })

const tools = [
  { name: "status", description: "Connected accounts", inputSchema: { type: "object", properties: {} } },
  { name: "connect_browser", description: "Get a pairing code", inputSchema: { type: "object", properties: {} } },
  {
    name: "list_requests",
    description: "List recorded requests",
    inputSchema: { type: "object", properties: {} },
  },
  { name: "get_request", description: "Read a request", inputSchema: { type: "object", properties: {} } },
  { name: "send_request", description: "Send a request", inputSchema: { type: "object", properties: {} } },
  { name: "compare_accounts", description: "Compare accounts", inputSchema: { type: "object", properties: {} } },
]

server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools }))

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const text =
    request.params.name === "status"
      ? "No browser is connected yet.\nCall connect_browser to get a code."
      : request.params.name === "connect_browser"
        ? "Code: 123456 (works once, for 10 minutes)"
        : request.params.name === "list_requests"
          ? "No requests match."
          : "fixture response"
  return { content: [{ type: "text" as const, text }] }
})

await server.connect(new StdioServerTransport())
