import { afterEach, beforeEach, describe, expect, test } from "bun:test"
import { LlmClientImpl } from "../../../src/argus/engagement/llm-client"

const realFetch = globalThis.fetch

const ENV_KEYS = [
  "LLM_API_KEY",
  "REFUSELESS_API_KEY",
  "UNCENSOREDLABS_API_KEY",
  "OPENAI_API_KEY",
  "ANTHROPIC_API_KEY",
  "LLM_API_URL",
  "LLM_MAX_TOKENS",
] as const

let savedEnv: Record<string, string | undefined> = {}

function urlOf(input: RequestInfo | URL): string {
  if (typeof input === "string") return input
  if (input instanceof URL) return input.href
  return input.url
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
}

function captureFetch(): { urls: string[]; bodies: Array<Record<string, unknown>> } {
  const captured = { urls: [] as string[], bodies: [] as Array<Record<string, unknown>> }
  const handler = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    captured.urls.push(urlOf(input))
    const body = typeof init?.body === "string" ? init.body : "{}"
    const parsed: unknown = JSON.parse(body)
    captured.bodies.push(isRecord(parsed) ? parsed : {})
    return new Response(
      JSON.stringify({ choices: [{ message: { content: "ok" } }], content: [{ text: "ok" }] }),
      { status: 200, headers: { "Content-Type": "application/json" } },
    )
  }
  // Bun's fetch type carries a `preconnect` member; keep it so the mock is a
  // complete replacement without an unsafe cast (CI typecheck enforces this).
  globalThis.fetch = Object.assign(handler, { preconnect: realFetch.preconnect })
  return captured
}

beforeEach(() => {
  savedEnv = {}
  for (const key of ENV_KEYS) {
    savedEnv[key] = process.env[key]
    delete process.env[key]
  }
})

afterEach(() => {
  globalThis.fetch = realFetch
  for (const key of ENV_KEYS) {
    if (savedEnv[key] === undefined) delete process.env[key]
    else process.env[key] = savedEnv[key]
  }
})

describe("LlmClientImpl", () => {
  test("defaults the completion budget to 2000", async () => {
    process.env.LLM_API_KEY = "sk-test"
    const captured = captureFetch()

    await new LlmClientImpl().complete("hi")

    expect(captured.bodies[0].max_tokens).toBe(2000)
  })

  test("honors LLM_MAX_TOKENS and keeps a 2000 floor", async () => {
    process.env.LLM_API_KEY = "sk-test"

    process.env.LLM_MAX_TOKENS = "6000"
    let captured = captureFetch()
    await new LlmClientImpl().complete("hi")
    expect(captured.bodies[0].max_tokens).toBe(6000)

    process.env.LLM_MAX_TOKENS = "300"
    captured = captureFetch()
    await new LlmClientImpl().complete("hi")
    expect(captured.bodies[0].max_tokens).toBe(2000)
  })

  test("applies the completion budget to the Anthropic endpoint too", async () => {
    process.env.LLM_API_KEY = "sk-ant-test"
    process.env.LLM_MAX_TOKENS = "4096"
    const captured = captureFetch()

    await new LlmClientImpl().complete("hi")

    expect(captured.urls[0]).toBe("https://api.anthropic.com/v1/messages")
    expect(captured.bodies[0].max_tokens).toBe(4096)
  })

  test("routes a REFUSELESS_API_KEY to the Refuseless endpoint", async () => {
    process.env.REFUSELESS_API_KEY = "rf-test-key"
    const captured = captureFetch()

    await new LlmClientImpl().complete("hi")

    expect(captured.urls[0]).toBe("https://api.refuseless.com/v1/chat/completions")
  })

  test("keeps LLM_API_URL as the override for the Refuseless endpoint", async () => {
    process.env.REFUSELESS_API_KEY = "rf-test-key"
    process.env.LLM_API_URL = "https://proxy.internal/v1/chat/completions"
    const captured = captureFetch()

    await new LlmClientImpl().complete("hi")

    expect(captured.urls[0]).toBe("https://proxy.internal/v1/chat/completions")
  })

  test("does not send a REFUSELESS_API_KEY to OpenAI when LLM_API_KEY is set", async () => {
    process.env.LLM_API_KEY = "sk-test"
    process.env.REFUSELESS_API_KEY = "rf-test-key"
    const captured = captureFetch()

    await new LlmClientImpl().complete("hi")

    expect(captured.urls[0]).toBe("https://api.openai.com/v1/chat/completions")
  })

  test("routes an UNCENSOREDLABS_API_KEY to the UncensoredLabs endpoint", async () => {
    process.env.UNCENSOREDLABS_API_KEY = "ul-test-key"
    const captured = captureFetch()

    await new LlmClientImpl().complete("hi")

    expect(captured.urls[0]).toBe("https://uncensoredlabs.dev/v1/chat/completions")
  })

  test("keeps LLM_API_URL as the override for the UncensoredLabs endpoint", async () => {
    process.env.UNCENSOREDLABS_API_KEY = "ul-test-key"
    process.env.LLM_API_URL = "https://proxy.internal/v1/chat/completions"
    const captured = captureFetch()

    await new LlmClientImpl().complete("hi")

    expect(captured.urls[0]).toBe("https://proxy.internal/v1/chat/completions")
  })
})
