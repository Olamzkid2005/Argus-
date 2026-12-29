import { describe, expect, test } from "bun:test"
import { mkdtempSync, readFileSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import {
  exportSessionHistory,
  extractTimeline,
  filterHistory,
  filterSessions,
  formatSessionHistory,
  resolveHistoryExportPath,
  summarizeSession,
  type HistoryProvider,
} from "../../../src/argus/observability/history"
import { historyCommand } from "../../../src/argus/commands/history"

const cachedAt = 1_700_000_000_000

function rawSession(overrides: Record<string, unknown> = {}) {
  return {
    id: "ses_history_1",
    title: "Assess app.test",
    agent: "authority-coordinator",
    time: { created: cachedAt, updated: cachedAt },
    metadata: {
      "argus.engagement": {
        engagementId: "ENG-1-1",
        target: "https://app.test",
        source: "assess",
        boundAt: cachedAt,
      },
      "argus.promptVersion": "v3",
      "argus.promptFingerprint": "sha256:abc",
      "argus.skillActivations": [
        { id: "skill-1", name: "recon-playbook", source: "library", role: "authority-coordinator", at: cachedAt },
      ],
      "argus.capabilitySnapshot": { role: "authority-coordinator", counts: { executable: 2 }, executable: ["read", "argus-history"] },
      secret: "sk-1234567890abcdefghijklmnop",
    },
    ...overrides,
  }
}

const messages = [
  {
    info: { id: "msg_1", role: "assistant", agent: "authority-coordinator", time: { created: cachedAt } },
    parts: [
      { type: "text", text: "Starting recon on app.test" },
      {
        type: "tool",
        tool: "bash",
        callID: "call_1",
        state: {
          status: "completed",
          title: "curl home page",
          input: { command: "curl -H 'Authorization: Bearer abcdefghijklmnop' https://app.test" },
          output: "HTTP/1.1 200 OK",
          time: { start: 1000, end: 1450 },
          metadata: { attempt: 2 },
        },
      },
      {
        type: "tool",
        tool: "read",
        callID: "call_2",
        state: {
          status: "error",
          input: { filePath: "/etc/passwd" },
          error: "denied",
          time: { start: 2000, end: 2010 },
        },
      },
    ],
  },
]

describe("milestone 8 — observability and execution history", () => {
  test("reads prompt version, fingerprint, skill activations, capability snapshot and binding from session metadata", () => {
    const session = summarizeSession(rawSession())
    expect(session.engagementId).toBe("ENG-1-1")
    expect(session.engagementTarget).toBe("https://app.test")
    expect(session.promptVersion).toBe("v3")
    expect(session.promptFingerprint).toBe("sha256:abc")
    expect(session.skillActivations).toHaveLength(1)
    expect(session.skillActivations[0]!.name).toBe("recon-playbook")
    expect(session.capabilitySnapshot).toMatchObject({ role: "authority-coordinator" })
    expect(JSON.stringify(session.metadata)).not.toContain("sk-1234567890abcdefghijklmnop")
  })

  test("builds a timeline with tool input/output/error, duration, retries and redaction", () => {
    const timeline = extractTimeline(messages as Array<Record<string, any>>)
    const tool = timeline.find((event) => event.kind === "tool" && event.tool === "bash")!
    expect(tool.status).toBe("completed")
    expect(tool.durationMs).toBe(450)
    expect(tool.retry).toBe(true)
    expect(tool.output).toContain("HTTP/1.1 200 OK")
    expect(JSON.stringify(tool.input)).not.toContain("abcdefghijklmnop")
    expect(JSON.stringify(tool.input)).toContain("[REDACTED]")
    const failed = timeline.find((event) => event.kind === "tool" && event.tool === "read")!
    expect(failed.status).toBe("error")
    expect(failed.error).toBe("denied")
    const text = timeline.find((event) => event.kind === "text")!
    expect(text.text).toContain("Starting recon")
  })

  test("filters sessions by engagement, agent and text; filters history by tool and query", () => {
    const session = summarizeSession(rawSession())
    expect(filterSessions([session], { engagementId: "ENG-1-1" })).toHaveLength(1)
    expect(filterSessions([session], { engagementId: "ENG-2-1" })).toHaveLength(0)
    expect(filterSessions([session], { agent: "authority-coordinator" })).toHaveLength(1)
    expect(filterSessions([session], { query: "v3" })).toHaveLength(1)
    const history = { session, timeline: extractTimeline(messages as Array<Record<string, any>>), children: [] }
    expect(filterHistory(history, { event: "bash" }).timeline).toHaveLength(1)
    expect(filterHistory(history, { query: "HTTP/1.1 200" }).timeline).toHaveLength(1)
    expect(filterHistory(history, { agent: "verifier" }).timeline).toHaveLength(0)
  })

  test("formats a readable history view and redacts exported JSON", () => {
    const session = summarizeSession(rawSession())
    const text = formatSessionHistory({
      session,
      timeline: extractTimeline(messages as Array<Record<string, any>>),
      children: [],
    })
    expect(text).toContain("Prompt: version=v3 fingerprint=sha256:abc")
    expect(text).toContain("Capability snapshot")
    expect(text).toContain("recon-playbook")
    expect(text).toContain("bash")
    expect(text).toContain("HTTP/1.1 200 OK")
    expect(text).toContain("duration=450ms")
    expect(text).toContain("retry=true")
    expect(text).not.toContain("abcdefghijklmnop")
    const exported = exportSessionHistory({
      session,
      timeline: extractTimeline(messages as Array<Record<string, any>>),
      children: [],
    })
    expect(exported).toContain("ses_history_1")
    expect(exported).not.toContain("abcdefghijklmnop")
  })

  test("/history lists, opens a session, searches and exports; missing provider is explicit", async () => {
    const provider: HistoryProvider = {
      listSessions: async () => [rawSession(), rawSession({ id: "ses_other", title: "Ordinary chat", metadata: {}, agent: "build" })],
      messages: async (id) => (id === "ses_history_1" ? (messages as Array<Record<string, any>>) : []),
    }
    expect(await historyCommand("", undefined)).toContain("needs the TUI server")
    const list = await historyCommand("", provider)
    expect(list).toContain("ses_history_1")
    expect(list).toContain("ENG-1-1")
    expect(list).toContain("prompt=v3")
    expect(list).toContain("ses_other")
    const open = await historyCommand("ses_history_1", provider)
    expect(open).toContain("Prompt: version=v3 fingerprint=sha256:abc")
    expect(open).toContain("Timeline (3 event(s))")
    expect(open).not.toContain("abcdefghijklmnop")
    const search = await historyCommand("search 200", provider)
    expect(search).toContain("ses_history_1")
    expect(search).toContain("bash")
    const dir = mkdtempSync(join(tmpdir(), "argus-history-"))
    try {
      const out = join(dir, "export.json")
      const exported = await historyCommand(`export ses_history_1 --out ${out}`, provider)
      expect(exported).toContain("Exported session ses_history_1")
      const body = readFileSync(out, "utf-8")
      expect(body).toContain("ses_history_1")
      expect(body).not.toContain("abcdefghijklmnop")
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("history export paths are confined to the history export directory", () => {
    const allowed = resolveHistoryExportPath("ses_history_1")
    expect(allowed.ok).toBe(true)
    if (allowed.ok) expect(allowed.path).toContain("ses_history_1.json")
    const nested = resolveHistoryExportPath("ses_history_1", join(tmpdir(), "argus-history-safe", "copy.json"))
    expect(nested.ok).toBe(false)
  })
})
