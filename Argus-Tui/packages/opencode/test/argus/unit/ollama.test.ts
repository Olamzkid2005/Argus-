import { afterEach, describe, expect, it } from "bun:test"
import { unloadLocalModelOnExit } from "../../../src/argus/ollama"

const realFetch = globalThis.fetch

function mockFetch(handler: (url: string, init?: RequestInit) => unknown) {
  globalThis.fetch = (async (url: string | URL | Request, init?: RequestInit) =>
    handler(String(url), init)) as typeof fetch
}

afterEach(() => {
  globalThis.fetch = realFetch
  delete process.env.ARGUS_MODE
  delete process.env.ARGUS_LOCAL_MODEL
  delete process.env.OLLAMA_HOST_URL
  delete process.env.OLLAMA_HOST
})

describe("unloadLocalModelOnExit", () => {
  it("does nothing when ARGUS_MODE is not 1", async () => {
    let calls = 0
    mockFetch(() => {
      calls++
      return { ok: true, json: async () => ({ models: [] }) }
    })
    await unloadLocalModelOnExit()
    expect(calls).toBe(0)
  })

  it("unloads the loaded model via keep_alive 0", async () => {
    process.env.ARGUS_MODE = "1"
    const posts: { url: string; body: string }[] = []
    mockFetch((url, init) => {
      if (url.endsWith("/api/ps")) {
        return { ok: true, json: async () => ({ models: [{ name: "qwen3-8b-nothink:latest" }] }) }
      }
      posts.push({ url, body: String(init?.body) })
      return { ok: true, arrayBuffer: async () => new ArrayBuffer(0) }
    })
    await unloadLocalModelOnExit()
    expect(posts).toHaveLength(1)
    expect(posts[0].url).toBe("http://localhost:11434/api/generate")
    expect(JSON.parse(posts[0].body)).toMatchObject({ model: "qwen3-8b-nothink:latest", keep_alive: 0 })
  })

  it("skips the unload request when the model is not loaded", async () => {
    process.env.ARGUS_MODE = "1"
    let posts = 0
    mockFetch((url) => {
      if (url.endsWith("/api/ps")) {
        return { ok: true, json: async () => ({ models: [] }) }
      }
      posts++
      return { ok: true, arrayBuffer: async () => new ArrayBuffer(0) }
    })
    await unloadLocalModelOnExit()
    expect(posts).toBe(0)
  })

  it("never throws when Ollama is unreachable", async () => {
    process.env.ARGUS_MODE = "1"
    mockFetch(() => {
      throw new Error("connection refused")
    })
    await unloadLocalModelOnExit()
  })
})
