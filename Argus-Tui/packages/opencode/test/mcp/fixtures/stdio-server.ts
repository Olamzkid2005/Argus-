/**
 * Minimal stdio MCP server used to prove Argus's own MCP client can discover a
 * locally configured server. Kept dependency-free beyond the MCP SDK so the
 * test does not depend on any external binary being installed.
 */
import { Server } from "@modelcontextprotocol/sdk/server/index.js"
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js"
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js"

const server = new Server({ name: "argus-test-fixture", version: "1.0.0" }, { capabilities: { tools: {} } })

server.setRequestHandler(ListToolsRequestSchema, async () => ({
  tools: [
    {
      name: "fixture_echo",
      description: "Echo back the provided text",
      inputSchema: {
        type: "object",
        properties: { text: { type: "string" } },
        required: ["text"],
      },
    },
  ],
}))

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  if (request.params.name !== "fixture_echo") throw new Error(`unknown tool: ${request.params.name}`)
  const text = String((request.params.arguments as Record<string, unknown> | undefined)?.text ?? "")
  return { content: [{ type: "text" as const, text }] }
})

await server.connect(new StdioServerTransport())
