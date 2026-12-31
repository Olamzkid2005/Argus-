/**
 * Minimal stdio MCP fixture for the live LLM integration test. It exposes a
 * small representative tool surface for one integration so the real model can
 * discover and call the tools without installing the full upstream servers.
 *
 * Usage: bun run live-integrations-server.ts <mcpad|pentester>
 */
import { Server } from "@modelcontextprotocol/sdk/server/index.js"
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js"
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js"

const mode = process.argv[2]

const mcpadTools = [
  {
    name: "find_users",
    description: "Find Active Directory users by name filter",
    inputSchema: { type: "object", properties: { filter: { type: "string" } } },
  },
  {
    name: "unlock_account",
    description: "Unlock an Active Directory account",
    inputSchema: { type: "object", properties: { username: { type: "string" } }, required: ["username"] },
  },
]

const pentesterTools = [
  {
    name: "run_sqlmap",
    description: "Run sqlmap against a URL",
    inputSchema: { type: "object", properties: { url: { type: "string" } }, required: ["url"] },
  },
]

const tools = mode === "pentester" ? pentesterTools : mcpadTools
const server = new Server(
  { name: `argus-live-${mode}-fixture`, version: "1.0.0" },
  { capabilities: { tools: {} } },
)

server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools }))
server.setRequestHandler(CallToolRequestSchema, async (request) => {
  return {
    content: [
      {
        type: "text" as const,
        text: `fixture ${mode}.${request.params.name} called with ${JSON.stringify(request.params.arguments ?? {})}`,
      },
    ],
  }
})

await server.connect(new StdioServerTransport())
