import { describe, expect, test } from "bun:test"
import { AccountTransportError } from "../../src/account/schema"
import { ConfigLoadError } from "@/config/error"
import { FormatError } from "../../src/cli/error"
import { UI } from "../../src/cli/ui"

describe("cli.error", () => {
  test("formats legacy and tagged config errors the same way", () => {
    const cases = [
      {
        tag: "ConfigJsonError",
        data: { path: "/tmp/opencode.jsonc", message: "Unexpected token" },
        expected: "Config file at /tmp/opencode.jsonc is not valid JSON(C): Unexpected token",
      },
      {
        tag: "ConfigDirectoryTypoError",
        data: { path: "/tmp/opencode.jsonc", dir: ".opencode", suggestion: "opencode" },
        expected:
          'Directory ".opencode" in /tmp/opencode.jsonc is not valid. Rename the directory to "opencode" or remove it. This is a common typo.',
      },
      {
        tag: "ConfigFrontmatterError",
        data: { path: "/tmp/AGENTS.md", message: "failed frontmatter" },
        expected: "failed frontmatter",
      },
      {
        tag: "ConfigInvalidError",
        data: {
          path: "/tmp/opencode.jsonc",
          message: "schema mismatch",
          issues: [{ message: "Expected string", path: ["provider", "id"] }],
        },
        expected: "Configuration is invalid at /tmp/opencode.jsonc: schema mismatch\n↳ Expected string provider.id",
      },
    ]

    for (const item of cases) {
      expect(FormatError({ name: item.tag, data: item.data })).toBe(item.expected)
      expect(FormatError({ _tag: item.tag, ...item.data })).toBe(item.expected)
    }
  })

  test("preserves multiline JSONC diagnostics without echoing the config text", () => {
    const data = {
      path: "/tmp/opencode.jsonc",
      message: "ValueExpected at line 3, column 1\nCommaExpected at line 4, column 1",
    }
    const expected = `Config file at ${data.path} is not valid JSON(C): ${data.message}`

    expect(FormatError({ name: "ConfigJsonError", data })).toBe(expected)
    expect(FormatError({ _tag: "ConfigJsonError", ...data })).toBe(expected)
  })

  test("formats typed configuration load errors with source and issues", () => {
    const error = new ConfigLoadError.LoadError({
      source: "/tmp/opencode.json",
      stage: "schema",
      message: "invalid value",
      issues: [{ path: ["username"], message: "invalid value" }],
    })
    expect(FormatError(error)).toBe(
      "Configuration is invalid at /tmp/opencode.json (schema)\n↳ username: invalid value",
    )
  })

  test("formats account transport errors clearly", () => {
    const error = new AccountTransportError({
      method: "POST",
      url: "https://console.opencode.ai/auth/device/code",
    })

    const formatted = FormatError(error)

    expect(formatted).toContain("Could not reach POST https://console.opencode.ai/auth/device/code.")
    expect(formatted).toContain("This failed before the server returned an HTTP response.")
    expect(formatted).toContain("Check your network, proxy, or VPN configuration and try again.")
  })

  test("formats legacy and tagged provider model errors the same way", () => {
    const data = {
      providerID: "anthropic",
      modelID: "claude-sonet-4",
      suggestions: ["claude-sonnet-4"],
    }
    const expected = [
      "Model not found: anthropic/claude-sonet-4",
      "Did you mean: claude-sonnet-4",
      "Try: `opencode models` to list available models",
      "Or check your config (opencode.json) provider/model names",
    ].join("\n")

    expect(FormatError({ name: "ProviderModelNotFoundError", data })).toBe(expected)
    expect(FormatError({ _tag: "ProviderModelNotFoundError", ...data })).toBe(expected)
  })

  test("formats legacy and tagged provider init errors the same way", () => {
    const data = { providerID: "anthropic" }
    const expected = 'Failed to initialize provider "anthropic". Check credentials and configuration.'

    expect(FormatError({ name: "ProviderInitError", data })).toBe(expected)
    expect(FormatError({ _tag: "ProviderInitError", ...data })).toBe(expected)
  })

  test("formats cancelled UI errors as empty output", () => {
    expect(FormatError(new UI.CancelledError())).toBe("")
  })
})

describe("cli.error configuration disclosure", () => {
  const SECRET = "sk-live-SECRETVALUE"

  const rawInvalid = (message: string, issues: Array<{ message: string; path: string[] }>) => ({
    name: "ConfigInvalidError",
    data: { path: "/tmp/opencode.json", message, issues },
  })

  test("raw ConfigInvalidError does not echo rejected values in issues", () => {
    const error = rawInvalid("schema mismatch", [
      { path: ["provider", "options", "apiKey"], message: `Expected string, got "${SECRET}"` },
      { path: ["username"], message: "Missing key" },
    ])
    const formatted = FormatError(error)!
    expect(formatted).not.toContain(SECRET)
    expect(formatted).not.toContain("sk-live")
    // Field paths and value-free messages survive.
    expect(formatted).toContain("provider.options.apiKey")
    expect(formatted).toContain("Expected string")
    expect(formatted).toContain("username")
    expect(formatted).toContain("Missing key")
  })

  test("raw ConfigInvalidError does not echo a whole rejected object", () => {
    const error = rawInvalid("", [
      {
        path: [],
        message: `Expected { readonly "port"?: number }, got {"apiKey":"${SECRET}","token":"abc"}`,
      },
    ])
    const formatted = FormatError(error)!
    expect(formatted).not.toContain(SECRET)
    expect(formatted).not.toContain("apiKey")
    // The expected shape is still useful and is kept.
    expect(formatted).toContain("Expected")
  })

  test("raw ConfigInvalidError does not echo the top-level message value", () => {
    const formatted = FormatError(
      rawInvalid(`failed to substitute {"Authorization":"Bearer ${SECRET}"}`, []),
    )!
    expect(formatted).not.toContain(SECRET)
    expect(formatted).not.toContain("Bearer")
  })

  test("ConfigJsonError does not echo document text", () => {
    const formatted = FormatError({
      name: "ConfigJsonError",
      data: { path: "/tmp/opencode.json", message: `--- JSONC Input --- {"apiKey":"${SECRET}"}` },
    })!
    expect(formatted).not.toContain(SECRET)
    expect(formatted).toContain("/tmp/opencode.json")
  })

  test("a nested cause chain is formatted safely", () => {
    const wrapped = new Error("ConfigInvalidError", {
      cause: { status: 400, body: rawInvalid("bad", [{ path: ["provider"], message: `got "${SECRET}"` }]) },
    })
    const formatted = FormatError(wrapped)!
    expect(formatted).not.toContain(SECRET)
    expect(formatted).toContain("provider")
  })

  test("typed ConfigLoadError never echoes values", () => {
    const error = new ConfigLoadError.LoadError({
      source: "/tmp/opencode.json",
      stage: "schema",
      message: "Expected string",
      issues: [{ path: ["apiKey"], message: `Expected string, got "${SECRET}"` }],
    })
    const formatted = FormatError(error)!
    expect(formatted).not.toContain(SECRET)
    expect(formatted).toContain("apiKey")
    expect(formatted).toContain("/tmp/opencode.json")
  })
})
