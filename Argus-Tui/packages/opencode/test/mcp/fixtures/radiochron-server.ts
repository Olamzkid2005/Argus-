/**
 * Minimal Radiochron-shaped stdio MCP server fixture: exposes the 17 portable
 * documented Radiochron tools so Argus's MCP discovery and lifecycle can be
 * tested without installing the real package or wireless hardware.
 */
import { Server } from "@modelcontextprotocol/sdk/server/index.js"
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js"
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js"
import { RADIOCHRON_PORTABLE_TOOL_NAMES } from "../../../src/argus/integrations/radiochron"

const server = new Server({ name: "radiochron-fixture", version: "0.0.0" }, { capabilities: { tools: {} } })

const tools = RADIOCHRON_PORTABLE_TOOL_NAMES.map((name) => ({
  name,
  description: `Radiochron fixture ${name}`,
  inputSchema: { type: "object", properties: {} },
}))

server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools }))

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const text =
    request.params.name === "wifi_status"
      ? JSON.stringify({ interfaces: [{ interface: { guid: "en0", state: "connected" } }] })
      : request.params.name === "wifi_analyze"
        ? JSON.stringify({ findings: [] })
        : "fixture response"
  return { content: [{ type: "text" as const, text }] }
})

await server.connect(new StdioServerTransport())
