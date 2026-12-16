/** @jsxImportSource @opentui/solid */
import { expect, test } from "bun:test"
import { Global } from "@opencode-ai/core/global"
import { createDefaultOpenTuiKeymap } from "@opentui/keymap/opentui"
import { testRender, useRenderer } from "@opentui/solid"
import { onCleanup } from "solid-js"
import { mkdir } from "node:fs/promises"
import path from "node:path"
import { tmpdir } from "../../fixture/fixture"
import { createTuiResolvedConfig } from "../../fixture/tui-runtime"
import { createEventSource, createFetch, directory, json, worktree } from "../../fixture/tui-sdk"

import { ArgsProvider } from "../../../src/cli/cmd/tui/context/args"
import { createExit, ExitProvider } from "../../../src/cli/cmd/tui/context/exit"
import { KVProvider } from "../../../src/cli/cmd/tui/context/kv"
import { ProjectProvider } from "../../../src/cli/cmd/tui/context/project"
import { SDKProvider } from "../../../src/cli/cmd/tui/context/sdk"
import { SyncProvider, useSync } from "../../../src/cli/cmd/tui/context/sync"
import { SyncProviderV2 } from "../../../src/cli/cmd/tui/context/sync-v2"
import { ThemeProvider } from "../../../src/cli/cmd/tui/context/theme"
import { LocalProvider } from "../../../src/cli/cmd/tui/context/local"
import { TuiConfigProvider } from "../../../src/cli/cmd/tui/context/tui-config"
import { PromptStashProvider } from "../../../src/cli/cmd/tui/component/prompt/stash"
import { FrecencyProvider } from "../../../src/cli/cmd/tui/component/prompt/frecency"
import { PromptHistoryProvider } from "../../../src/cli/cmd/tui/component/prompt/history"
import { PromptRefProvider } from "../../../src/cli/cmd/tui/context/prompt"
import { EditorContextProvider } from "../../../src/cli/cmd/tui/context/editor"
import { RouteProvider, useRoute } from "../../../src/cli/cmd/tui/context/route"
import { DialogProvider } from "../../../src/cli/cmd/tui/ui/dialog"
import { ToastProvider } from "../../../src/cli/cmd/tui/ui/toast"
import { OpencodeKeymapProvider, registerOpencodeKeymap } from "../../../src/cli/cmd/tui/keymap"
import { Session } from "../../../src/cli/cmd/tui/routes/session"

const parentID = "ses_parent"
const childID = "ses_child"

const time = { created: 1, updated: 2 }
const tokens = { input: 10, output: 5, reasoning: 0, cache: { read: 0, write: 0 } }

const parent = {
  id: parentID,
  slug: "parent",
  title: "Audit run",
  projectID: "proj_test",
  directory,
  version: "1.0.0",
  time,
}

const child = {
  id: childID,
  slug: "child",
  parentID,
  title: "Fix bug (@recon subagent)",
  projectID: "proj_test",
  directory,
  version: "1.0.0",
  time,
}

const parentMessages = [
  {
    info: {
      id: "msg_parent_asst",
      sessionID: parentID,
      role: "assistant" as const,
      agent: "build",
      mode: "build",
      modelID: "model",
      providerID: "test",
      path: { cwd: directory, root: worktree },
      cost: 0,
      tokens,
      time: { created: 2, completed: 3 },
    },
    parts: [
      {
        id: "prt_task",
        sessionID: parentID,
        messageID: "msg_parent_asst",
        type: "tool",
        tool: "task",
        callID: "call_task",
        state: {
          status: "completed",
          title: "Fix bug",
          input: { description: "Fix bug", subagent_type: "recon", prompt: "look" },
          output: "<task result />",
          // A transcript persisted before session references stopped being
          // redacted carries __REDACTED__ here. The task row must still open
          // the child session by resolving it from the session list.
          metadata: {
            parentSessionId: "__REDACTED__",
            sessionId: "__REDACTED__",
            model: { providerID: "test", modelID: "model" },
          },
          time: { start: 3, end: 4 },
        },
      },
    ],
  },
] as { info: Record<string, unknown>; parts?: unknown[] }[]

const childMessages = [
  {
    info: {
      id: "msg_child_user",
      sessionID: childID,
      role: "user" as const,
      time: { created: 3 },
      agent: "general",
      model: { providerID: "test", modelID: "model" },
    },
    parts: [
      { id: "prt_cu", sessionID: childID, messageID: "msg_child_user", type: "text", text: "Audit agent core" },
    ],
  },
  {
    info: {
      id: "msg_child_asst",
      sessionID: childID,
      parentID: "msg_child_user",
      role: "assistant" as const,
      agent: "general",
      mode: "general",
      modelID: "model",
      providerID: "test",
      path: { cwd: directory, root: worktree },
      cost: 0,
      tokens,
      time: { created: 4, completed: 5 },
    },
    parts: [
      {
        id: "prt_ca",
        sessionID: childID,
        messageID: "msg_child_asst",
        type: "tool",
        tool: "bash",
        callID: "call_1",
        state: {
          status: "completed",
          title: "List files",
          input: { command: "ls" },
          output: "package.json\n",
          metadata: {},
          time: { start: 5, end: 6 },
        },
      },
    ],
  },
  // A message that arrived from the stream before its parts were attached.
  // Hydration used to call `message.parts.flatMap(...)` unguarded and took the
  // TUI down with it.
  {
    info: {
      id: "msg_child_pending",
      sessionID: childID,
      parentID: "msg_child_user",
      role: "assistant" as const,
      agent: "general",
      mode: "general",
      modelID: "model",
      providerID: "test",
      path: { cwd: directory, root: worktree },
      cost: 0,
      tokens,
      time: { created: 7 },
    },
  },
] as { info: Record<string, unknown>; parts?: unknown[] }[]

async function wait(fn: () => boolean, timeout = 4000) {
  const start = Date.now()
  while (!fn()) {
    if (Date.now() - start > timeout) throw new Error("timed out waiting for condition")
    await Bun.sleep(10)
  }
}

function Harness(props: {
  onReady: (ctx: {
    sync: ReturnType<typeof useSync>
    navigate: (id: string) => void
    route: () => { type: string; sessionID?: string }
  }) => void
}) {
  const renderer = useRenderer()
  const keymap = createDefaultOpenTuiKeymap(renderer)
  const config = createTuiResolvedConfig({})
  const off = registerOpencodeKeymap(keymap, renderer, config)
  onCleanup(off)

  function Probe() {
    const sync = useSync()
    const route = useRoute()
    props.onReady({
      sync,
      navigate: (id: string) => route.navigate({ type: "session", sessionID: id }),
      route: () => route.data,
    })
    return <Session />
  }

  return (
    <OpencodeKeymapProvider keymap={keymap}>
      <ArgsProvider>
        <ExitProvider exit={createExit(async () => {})}>
          <KVProvider>
            <ToastProvider>
              <RouteProvider initialRoute={{ type: "session", sessionID: parentID }}>
                <TuiConfigProvider config={config}>
                  <SDKProvider url="http://test" directory={directory} fetch={fetch} events={events.source}>
                    <ProjectProvider>
                      <SyncProvider>
                        <SyncProviderV2>
                          <ThemeProvider mode="dark">
                            <LocalProvider>
                              <PromptStashProvider>
                                <DialogProvider>
                                  <FrecencyProvider>
                                    <PromptHistoryProvider>
                                      <PromptRefProvider>
                                        <EditorContextProvider>
                                          <Probe />
                                        </EditorContextProvider>
                                      </PromptRefProvider>
                                    </PromptHistoryProvider>
                                  </FrecencyProvider>
                                </DialogProvider>
                              </PromptStashProvider>
                            </LocalProvider>
                          </ThemeProvider>
                        </SyncProviderV2>
                      </SyncProvider>
                    </ProjectProvider>
                  </SDKProvider>
                </TuiConfigProvider>
              </RouteProvider>
            </ToastProvider>
          </KVProvider>
        </ExitProvider>
      </ArgsProvider>
    </OpencodeKeymapProvider>
  )
}

const events = createEventSource()

const fetchSession = (id: string) => (id === parentID ? parent : id === childID ? child : undefined)

const calls = createFetch((url) => {
  const messages = url.pathname.match(/^\/session\/([^/]+)\/messages?$/)
  if (messages) {
    const id = decodeURIComponent(messages[1])
    if (id === childID) return json(childMessages)
    if (id === parentID) return json(parentMessages)
    return json([])
  }
  const one = url.pathname.match(/^\/session\/([^/]+)$/)
  if (one) {
    const session = fetchSession(decodeURIComponent(one[1]))
    if (session) return json(session)
  }
  if (url.pathname === "/session") return json([parent, child])
  if (url.pathname === "/session/status") return json({})
  return undefined
})

const fetch = calls.fetch

test("opening a running subagent session does not crash the TUI", async () => {
  const previous = { state: Global.Path.state, config: Global.Path.config }
  await using tmp = await tmpdir()
  Global.Path.state = path.join(tmp.path, "state")
  Global.Path.config = path.join(tmp.path, "config")
  await mkdir(Global.Path.state, { recursive: true })
  await mkdir(Global.Path.config, { recursive: true })
  await Bun.write(path.join(Global.Path.state, "kv.json"), "{}")

  let ctx!: {
    sync: ReturnType<typeof useSync>
    navigate: (id: string) => void
    route: () => { type: string; sessionID?: string }
  }
  const app = await testRender(() => <Harness onReady={(value) => (ctx = value)} />)
  try {
    await wait(() => ctx !== undefined)
    await wait(() => ctx.sync.status === "complete", 6000)
    await wait(() => ctx.sync.data.message[parentID] !== undefined, 6000)

    ctx.navigate(childID)
    await Bun.sleep(200)

    expect(ctx.sync.data.session.some((item) => item.id === childID)).toBe(true)
    // The child session hydrates its messages, including the one with no parts.
    expect((ctx.sync.data.message[childID] ?? []).length).toBe(3)
    // Navigating back to the parent and into the subagent again must stay stable.
    ctx.navigate(parentID)
    await Bun.sleep(50)
    ctx.navigate(childID)
    await Bun.sleep(50)
    expect(ctx.sync.data.session.some((item) => item.id === childID)).toBe(true)
  } finally {
    app.renderer.destroy()
    Global.Path.state = previous.state
    Global.Path.config = previous.config
  }
})

test("clicking a subagent row with redacted metadata still opens its child session", async () => {
  const previous = { state: Global.Path.state, config: Global.Path.config }
  await using tmp = await tmpdir()
  Global.Path.state = path.join(tmp.path, "state")
  Global.Path.config = path.join(tmp.path, "config")
  await mkdir(Global.Path.state, { recursive: true })
  await mkdir(Global.Path.config, { recursive: true })
  await Bun.write(path.join(Global.Path.state, "kv.json"), "{}")

  let ctx!: {
    sync: ReturnType<typeof useSync>
    navigate: (id: string) => void
    route: () => { type: string; sessionID?: string }
  }
  const app = await testRender(() => <Harness onReady={(value) => (ctx = value)} />, { width: 120, height: 40 })
  try {
    await wait(() => ctx !== undefined)
    await wait(() => ctx.sync.status === "complete", 6000)
    await wait(() => (ctx.sync.data.message[parentID] ?? []).length > 0, 6000)

    let row: ReturnType<typeof app.renderer.root.findDescendantById> | undefined
    await wait(() => {
      row = app.renderer.root.findDescendantById("tool-inline-subagent-prt_task")
      return row !== undefined
    }, 6000)
    if (!row) throw new Error("task row did not render")

    // The row sits below its top margin once laid out; click inside its text.
    await app.mockMouse.click(Math.floor(row.x + 10), Math.floor(row.screenY + 1))
    await wait(() => ctx.route().type === "session" && ctx.route().sessionID === childID, 6000)
    expect(ctx.route().sessionID).toBe(childID)
    // The child's messages are hydrated rather than having the TUI exit.
    expect((ctx.sync.data.message[childID] ?? []).length).toBe(3)
  } finally {
    app.renderer.destroy()
    Global.Path.state = previous.state
    Global.Path.config = previous.config
  }
})
