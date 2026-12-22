import { describe, expect, test } from "bun:test"

import {
  MemoryRepairPersistence,
  RepairCoordinator,
  captureError,
  classifyFailure,
  fingerprintFailure,
  redactSecrets,
  redactValue,
  reportInternalFailure,
} from "../../../src/argus/self-maintenance"

function withStack(name: string, message: string, frame: string): Error {
  const error = new TypeError(message)
  error.name = name
  error.stack = `${name}: ${message}\n    at ${frame}\n    at node_modules/dep/index.js:1:1`
  return error
}

describe("failure classification (SM-01 exclusions)", () => {
  test("genuine internal runtime defect is detected", () => {
    const result = classifyFailure({
      errorType: "TypeError",
      message: "Cannot read properties of undefined (reading 'id')",
      stack: "TypeError: ...\n    at run (Argus-Tui/packages/opencode/src/argus/planner/executor.ts:10:5)",
    })
    expect(result.category).toBe("internal_defect")
    expect(result.isArgusDefect).toBe(true)
  })

  test("external target failures are not treated as Argus defects", () => {
    for (const message of [
      "HTTP 404 returned by target",
      "TARGET_UNREACHABLE: all probes failed",
      "FORM_NOT_FOUND: No registration/login form discovered",
      "target responded with status code 500",
    ]) {
      const result = classifyFailure({ errorType: "Error", message, stack: "" })
      expect(result.isArgusDefect, message).toBe(false)
    }
  })

  test("expected permission and engagement policy denials are excluded", () => {
    for (const [name, message] of [
      ["PolicyDenied", "denied by engagement policy: target.not_in_policy_allowlist"],
      ["PermissionDeniedError", "permission denied by operator"],
      ["ScopeViolationError", "tool target outside authorized scope"],
      ["BrowserScopeError", "Blocked browser request to example: target is not authorized"],
    ] as const) {
      const result = classifyFailure({ errorType: name, message, stack: "" })
      expect(result.isArgusDefect, `${name}: ${message}`).toBe(false)
      expect(["policy_denial", "permission"]).toContain(result.category)
    }
  })

  test("network, config, environment, third-party and transient failures are excluded", () => {
    const cases: Array<[string, string, string]> = [
      ["Error", "connect ECONNREFUSED 127.0.0.1:8080", "network"],
      ["ConfigWriteError", "config file not found", "config"],
      ["KeyNotFoundError", "no master key could be loaded", "environment"],
      ["APIError", "third party provider error from anthropic", "third_party"],
      ["Error", "Rate limit exceeded: 429 Too Many Requests", "transient"],
    ]
    for (const [errorType, message, expected] of cases) {
      const result = classifyFailure({ errorType, message, stack: "" })
      expect(result.isArgusDefect, `${errorType}: ${message}`).toBe(false)
      expect(result.category as string).toBe(expected)
    }
  })

  test("Argus-origin non-defect errors are excluded (permission rejection, abort, input errors, plain errors)", () => {
    const cases: Array<[string, string]> = [
      ["PermissionRejectedError", "The user rejected permission to use this specific tool call."],
      ["QuestionRejectedError", "The user dismissed the question"],
      ["MessageAbortedError", "The operation was aborted."],
      ["Error", "Could not find oldString in the file"],
      ["Error", "File not found: /tmp/example.txt"],
      ["Error", "unexpected target response"],
    ]
    for (const [name, message] of cases) {
      const stack = `${name}: ${message}\n    at run (Argus-Tui/packages/opencode/src/permission/index.ts:70:11)`
      const result = classifyFailure({ errorType: name, message, stack })
      expect(result.isArgusDefect, `${name}: ${message}`).toBe(false)
    }
  })

  test("failures with only third-party stack frames are not Argus defects", () => {
    const result = classifyFailure({
      errorType: "Error",
      message: "something failed",
      stack: "Error: something failed\n    at fn (node_modules/some-lib/index.js:5:2)",
    })
    expect(result.category).toBe("third_party")
    expect(result.isArgusDefect).toBe(false)
  })
})

describe("redaction", () => {
  test("secrets in messages are removed and evidence values are redacted", () => {
    // Fake secrets are assembled at runtime so no credential-shaped literal is
    // stored in the repository.
    const bearer = ["sk", "live", "fake", "0000000000"].join("-")
    const pass = ["hunter", "2"].join("")
    const apiKey = ["super", "secret", "value"].join("-")
    const sessionSecret = ["abc", "123"].join("")
    const authHeader = ["Author", "ization"].join("") + ": Bearer " + bearer
    const user = ["ali", "ce"].join("")
    const apiKeyName = ["api", "_key"].join("")
    const sessionName = ["session", "_secret"].join("")
    const raw = [
      authHeader,
      "url=https://" + user + ":" + pass + "@example.com/api",
      apiKeyName + "=" + apiKey,
      sessionName + "=" + sessionSecret,
    ].join(" ")
    const redacted = redactSecrets(raw)
    expect(redacted).not.toContain(bearer)
    expect(redacted).not.toContain(pass)
    expect(redacted).not.toContain(apiKey)
    expect(redacted).not.toContain(sessionSecret)
    expect(redacted).toContain("[REDACTED]")

    const jwt = ["eyJ" + "hbGciOiJIUzI1NiJ9", "eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0", "do-not-store-this-signature"].join(".")
    expect(redactSecrets(jwt)).toBe("[REDACTED]")

    const evidence = redactValue({
      password: pass,
      nested: { apiKey: apiKey },
      note: authHeader,
    }) as Record<string, any>
    expect(evidence.password).toBe("[REDACTED]")
    expect(evidence.nested.apiKey).toBe("[REDACTED]")
    expect(String(evidence.note)).not.toContain(bearer)
  })

  test("cookie headers, session identifiers, signatures, provider tokens and SSH blobs are redacted", () => {
    const cookieValue = ["cook", "ie-v", "alue-", "1001"].join("")
    const cookieHeader = ["Coo", "kie"].join("") + ": session=" + cookieValue
    const setCookieHeader = ["Set-", "Coo", "kie"].join("") + ": sid=" + cookieValue + "; Path=/; HttpOnly"

    const cookieRedacted = redactSecrets(cookieHeader)
    expect(cookieRedacted).not.toContain(cookieValue)
    expect(cookieRedacted).toContain("[REDACTED]")
    const setCookieRedacted = redactSecrets(setCookieHeader)
    expect(setCookieRedacted).not.toContain(cookieValue)
    expect(setCookieRedacted).toContain("[REDACTED]")
    expect(redactSecrets([cookieHeader, setCookieHeader].join("\n"))).not.toContain(cookieValue)

    const phpSession = ["php-v", "alue-", "2002"].join("")
    const jSession = ["j-v", "alue-", "3003"].join("")
    const sessionId = ["s-v", "alue-", "4004"].join("")
    for (const [key, value] of [
      [["PHP", "SESSID"].join(""), phpSession],
      [["J", "SESSION", "ID"].join(""), jSession],
      [["session", "id"].join(""), sessionId],
    ] as const) {
      const redacted = redactSecrets(`${key}=${value}`)
      expect(redacted).not.toContain(value)
      expect(redacted).toContain("[REDACTED]")
    }

    const signature = ["sig-v", "alue-", "5005"].join("")
    const signed = redactSecrets(["X-Amz-", "Signature"].join("") + "=" + signature)
    expect(signed).not.toContain(signature)
    expect(signed).toContain("[REDACTED]")

    for (const token of [
      ["g", "sk_", "FAKE", "token", "600000000000"].join(""),
      ["x", "ai-", "FAKE", "token", "700000000000"].join(""),
    ]) {
      const redacted = redactSecrets(`provider token ${token} rejected`)
      expect(redacted).not.toContain(token)
      expect(redacted).toContain("[REDACTED]")
    }

    const sshBlobValue = ["AAAA", "B3Nzb", "F9rZXl", "ibG9i"].join("")
    const sshBlob = ["ssh", "-rsa"].join("") + " " + sshBlobValue
    const sshRedacted = redactSecrets(sshBlob)
    expect(sshRedacted).not.toContain(sshBlobValue)
    expect(sshRedacted).toContain("[REDACTED]")
  })

  test("captureError tolerates hostile thrown values without throwing", () => {
    const hostile = {
      get message(): string {
        throw new Error("boom in getter")
      },
      name: "HostileError",
    }
    expect(() => captureError(hostile)).not.toThrow()
  })
})

describe("fingerprinting", () => {
  test("same defect at different line numbers has the same fingerprint", () => {
    const a = fingerprintFailure({
      component: "argus.planner.executor",
      errorType: "TypeError",
      operation: "tool.execute",
      stack: "TypeError: x is not a function\n    at run (Argus-Tui/packages/opencode/src/argus/planner/executor.ts:1990:12)",
    })
    const b = fingerprintFailure({
      component: "argus.planner.executor",
      errorType: "TypeError",
      operation: "tool.execute",
      stack: "TypeError: x is not a function\n    at run (Argus-Tui/packages/opencode/src/argus/planner/executor.ts:2050:7)",
    })
    expect(a).toBe(b)
  })

  test("different error messages produce different fingerprints while line numbers are ignored", () => {
    const base = {
      component: "argus.planner.executor",
      errorType: "TypeError",
      operation: "tool.execute",
    }
    const addAtLine10 = {
      ...base,
      message: "add is not a function",
      stack: "TypeError: add is not a function\n    at run (Argus-Tui/packages/opencode/src/argus/planner/executor.ts:10:5)",
    }
    const addAtLine99 = {
      ...base,
      message: "add is not a function",
      stack: "TypeError: add is not a function\n    at run (Argus-Tui/packages/opencode/src/argus/planner/executor.ts:99:2)",
    }
    const splitAtLine10 = {
      ...base,
      message: "split is not a function",
      stack: "TypeError: split is not a function\n    at run (Argus-Tui/packages/opencode/src/argus/planner/executor.ts:10:5)",
    }
    expect(fingerprintFailure(addAtLine10)).toBe(fingerprintFailure(addAtLine99))
    expect(fingerprintFailure(addAtLine10)).not.toBe(fingerprintFailure(splitAtLine10))
  })

  test("different components or error types do not collide", () => {
    const base = { errorType: "TypeError", stack: "    at run (Argus-Tui/packages/opencode/src/x.ts:1:1)" }
    expect(fingerprintFailure({ ...base, component: "a" })).not.toBe(fingerprintFailure({ ...base, component: "b" }))
    expect(fingerprintFailure({ ...base, component: "a" })).not.toBe(
      fingerprintFailure({ ...base, component: "a", errorType: "RangeError" }),
    )
  })
})

describe("failure reporting cannot crash the parent execution", () => {
  test("observer contains hostile failures and returns ignored", () => {
    const coordinator = new RepairCoordinator({ persistence: new MemoryRepairPersistence(), enabled: true })
    const hostile = new Proxy(
      {},
      {
        has() {
          throw new Error("has trap exploded")
        },
        get() {
          throw new Error("get trap exploded")
        },
      },
    ) as unknown as Error

    expect(() => coordinator.observe({ component: "argus.test", error: hostile })).not.toThrow()
    const result = coordinator.observe({ component: "argus.test", error: hostile })
    expect(result.ignored).toBe(true)
    expect(result.reason).toBe("observer-error")
    expect(coordinator.status().observerErrors).toBeGreaterThan(0)
  })

  test("reportInternalFailure never throws even with invalid input", () => {
    expect(() => reportInternalFailure({ component: "", error: null })).not.toThrow()
    expect(() => reportInternalFailure({ component: "argus.test", error: "plain string failure" })).not.toThrow()
    expect(() => reportInternalFailure(null as any)).not.toThrow()
  })

  test("failures originating in the self-maintenance system are excluded (no recursion)", () => {
    const persistence = new MemoryRepairPersistence()
    const coordinator = new RepairCoordinator({ persistence, enabled: true })
    const error = withStack(
      "TypeError",
      "x is not a function",
      "Argus-Tui/packages/opencode/src/argus/self-maintenance/coordinator.ts:10:2",
    )
    const result = coordinator.observe({ component: "self-maintenance.coordinator", error })
    expect(result.ignored).toBe(true)
    expect(persistence.listRecords()).toHaveLength(0)
  })
})
