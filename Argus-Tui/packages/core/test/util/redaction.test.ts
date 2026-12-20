import { describe, expect, test } from "bun:test"
import {
  detectSecrets,
  isSensitiveKey,
  redactExecutableText,
  redactText,
  redactToolInput,
  redactValue,
} from "../../src/util/redaction"

describe("redactText", () => {
  test("redacts authorization and proxy authorization headers", () => {
    expect(redactText("Authorization: Bearer synthetic-token-value")).toBe("Authorization: Bearer __REDACTED__")
    expect(redactText('"Proxy-Authorization": "Basic dXNlcjpwYXNz"')).toBe('"Proxy-Authorization": "__REDACTED__"')
    expect(redactText("Authorization: ApiKey synthetic-value")).toBe("Authorization: ApiKey __REDACTED__")
  })

  test("redacts sensitive authentication headers", () => {
    const redacted = redactText("X-API-Key: synthetic-header-secret")
    expect(redacted).toBe("X-API-Key: __REDACTED__")
    expect(redactText("X-Auth-Token: synthetic-token")).toBe("X-Auth-Token: __REDACTED__")
  })

  test("redacts session cookies while keeping cookie names", () => {
    expect(redactText("Cookie: session=synthetic-cookie; csrftoken=synthetic-csrf")).toBe(
      "Cookie: session=__REDACTED__; csrftoken=__REDACTED__",
    )
    expect(redactText("Set-Cookie: sid=synthetic; HttpOnly")).toBe("Set-Cookie: sid=__REDACTED__; HttpOnly")
  })

  test("redacts JWTs", () => {
    const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzeW50aGV0aWMifQ.c3ludGhldGljLXNpZw"
    expect(redactText(`token ${jwt} end`)).toBe("token __REDACTED_JWT__ end")
  })

  test("redacts provider api keys", () => {
    expect(redactText("sk-synthetic012345678901234567890")).toBe("__REDACTED_API_KEY__")
    expect(redactText("AKIAIOSFODNN7EXAMPLE")).toBe("__REDACTED_AWS_KEY__")
    expect(redactText("ghp_synthetic012345678901234567890123456789")).toBe("__REDACTED_GITHUB_TOKEN__")
  })

  test("redacts password and secret assignments but keeps the parameter name", () => {
    expect(redactText("password=synthetic-password")).toBe("password=__REDACTED__")
    expect(redactText("db_password: synthetic-password")).toBe("db_password: __REDACTED__")
    expect(redactText('client_secret="synthetic-secret"')).toBe('client_secret="__REDACTED__"')
  })

  test("redacts credentials embedded in URL query parameters and strips usernames/passwords", () => {
    expect(redactText("GET /api/v1/users/42?token=synthetic&page=2 HTTP/1.1")).toBe(
      "GET /api/v1/users/42?token=__REDACTED__&page=2 HTTP/1.1",
    )
    expect(redactText("https://operator:synthetic-password@example.test/login")).toBe(
      "https://__REDACTED_CREDS__@example.test/login",
    )
    expect(redactText("postgres://dbuser:synthetic@db.example.test:5432/app")).toBe(
      "postgres://__REDACTED_CREDS__@db.example.test:5432/app",
    )
    expect(redactText("smtp://mailer:synthetic@mail.example.test:587")).toBe(
      "smtp://__REDACTED_CREDS__@mail.example.test:587",
    )
  })

  test("redacts private key blocks", () => {
    const key = "-----BEGIN RSA PRIVATE KEY-----\nsynthetic-material\n-----END RSA PRIVATE KEY-----"
    expect(redactText(key)).toBe("__REDACTED_PRIVATE_KEY__")
  })

  test("is idempotent", () => {
    const samples = [
      "Authorization: Bearer synthetic",
      "password=synthetic",
      "postgres://user:synthetic@host/db",
      "Cookie: a=synthetic; b=synthetic",
      "?api_key=synthetic",
    ]
    for (const sample of samples) {
      const once = redactText(sample)
      expect(redactText(once)).toBe(once)
    }
  })

  test("redacts plain-text assignments for structured credential aliases", () => {
    expect(redactText("DB_PASS=synthetic-value")).toBe("DB_PASS=__REDACTED__")
    expect(redactText("SMTP_PASS=synthetic-value")).toBe("SMTP_PASS=__REDACTED__")
    expect(redactText("PRIVATE_KEY=synthetic-value")).toBe("PRIVATE_KEY=__REDACTED__")
    expect(redactText("SESSION_ID=synthetic-value")).toBe("SESSION_ID=__REDACTED__")
    expect(redactText('DB_PASSWORD = "synthetic value"  # keep comment')).toBe(
      'DB_PASSWORD = "__REDACTED__"  # keep comment',
    )
    expect(redactText("export API_TOKEN='synthetic-token'")).toBe("export API_TOKEN='__REDACTED__'")
  })

  test("keeps false-positive protection for ordinary assignments", () => {
    const text = "token_count=42 user_id=7 page=2 status=200 compass=north bypass=true"
    expect(redactText(text)).toBe(text)
    expect(detectSecrets(text)).toEqual([])
  })

  test("does not destroy ordinary identifiers, endpoints or status codes", () => {
    const text = "GET /api/v1/users/42?page=2 returned 200 in 12ms; token_count=42; user_id=7; password reset endpoint"
    expect(redactText(text)).toBe(text)
    expect(detectSecrets(text)).toEqual([])
  })
})

describe("redactValue", () => {
  test("recursively sanitizes nested structures and credential-named keys", () => {
    const input = {
      headers: { Authorization: "Bearer synthetic", "X-Trace-Id": "keep-me" },
      body: { username: "operator", password: "synthetic", nested: [{ apiKey: "synthetic" }] },
      url: "https://app.test/cb?access_token=synthetic&state=keep",
      status: 403,
      path: "/api/v1/users/42",
      timestamp: 1765507200000,
    }
    const output = redactValue(input)
    expect(output.headers.Authorization).toBe("__REDACTED__")
    expect(output.headers["X-Trace-Id"]).toBe("keep-me")
    expect(output.body.username).toBe("operator")
    expect(output.body.password).toBe("__REDACTED__")
    expect(output.body.nested[0]?.apiKey).toBe("__REDACTED__")
    expect(output.url).toBe("https://app.test/cb?access_token=__REDACTED__&state=keep")
    expect(output.status).toBe(403)
    expect(output.path).toBe("/api/v1/users/42")
    expect(output.timestamp).toBe(1765507200000)
  })

  test("does not mutate the value it was given", () => {
    const input = { authorization: "Bearer synthetic", nested: { password: "synthetic" } }
    redactValue(input)
    expect(input.authorization).toBe("Bearer synthetic")
    expect(input.nested.password).toBe("synthetic")
  })

  test("redacts error messages, stacks and causes", () => {
    const error = new Error("request failed with Authorization: Bearer synthetic")
    error.cause = new Error("postgres://user:synthetic@db/app")
    const output = redactValue({ error }) as unknown as { error: Record<string, unknown> }
    expect(output.error.message).toBe("request failed with Authorization: Bearer __REDACTED__")
    expect(String(output.error.stack)).not.toContain("synthetic")
    expect(JSON.stringify(output.error.cause)).toContain("__REDACTED_CREDS__")
  })

  test("handles circular references without throwing", () => {
    const input: Record<string, unknown> = { token: "synthetic" }
    input.self = input
    const output = redactValue(input) as Record<string, unknown>
    expect(output.token).toBe("__REDACTED__")
    expect(output.self).toBe("[truncated:circular]")
  })

  test("recognizes credential-shaped key names only", () => {
    expect(isSensitiveKey("Authorization")).toBe(true)
    expect(isSensitiveKey("x-api-key")).toBe(true)
    expect(isSensitiveKey("aws_secret_access_key")).toBe(true)
    expect(isSensitiveKey("token_count")).toBe(false)
    expect(isSensitiveKey("keyboard")).toBe(false)
  })
})

describe("executable tool input redaction", () => {
  const bearer = "synthetic-bearer-0123456789"
  const query = "synthetic-query-token-0123456789"

  test("preserves header names, heredocs and code that references an auth header", () => {
    const script = [
      "cat > /tmp/auth_flow.py <<'PY'",
      "import urllib.request",
      'headers = {"Authorization": token}',
      'headers["Authorization"] = f"Bearer {token}"',
      'print("Authorization: Bearer {token}")',
      "request = urllib.request.Request(url, headers=headers)",
      "PY",
    ].join("\n")
    expect(redactExecutableText(script)).toBe(script)
    const value = { command: script }
    expect(redactToolInput(value)).toEqual(value)
    expect(redactToolInput(value)).not.toBe(value)
    expect(value.command).toBe(script)
  })

  test("keeps JavaScript request code intact when it contains auth tokens as variables", () => {
    const script = [
      "const headers = {",
      '  Authorization: `Bearer ${session.token}`,',
      '  "Content-Type": "application/json",',
      "}",
      "const url = `https://api.example.test/v1/users?access_token=${session.token}`",
      "await fetch(url, { headers })",
    ].join("\n")
    expect(redactExecutableText(script)).toBe(script)
  })

  test("masks literal authorization and query credentials while keeping the syntax", () => {
    const command = `curl -s -H "Authorization: Bearer ${bearer}" "https://api.example.test/v1/users/42?token=${query}&page=2"`
    const redacted = redactExecutableText(command)
    expect(redacted).not.toContain(bearer)
    expect(redacted).not.toContain(query)
    expect(redacted).toContain('"Authorization: Bearer __REDACTED__"')
    expect(redacted).toContain("?token=__REDACTED__&page=2")
    expect(redacted).toContain("/v1/users/42")
  })

  test("masks literal sensitive object values for display without mutating the input", () => {
    const input = {
      headers: { Authorization: `Bearer ${bearer}`, "X-Trace-Id": "keep-me" },
      nested: { password: "synthetic-password-value", token: "$SESSION_TOKEN" },
      command: `curl -H "Authorization: Bearer ${bearer}" https://api.example.test`,
    }
    const redacted = redactToolInput(input)
    expect(redacted.headers.Authorization).toBe("Bearer __REDACTED__")
    expect(redacted.headers["X-Trace-Id"]).toBe("keep-me")
    expect(redacted.nested.password).toBe("__REDACTED__")
    expect(redacted.nested.token).toBe("$SESSION_TOKEN")
    expect(redacted.command).not.toContain(bearer)
    expect(input.headers.Authorization).toBe(`Bearer ${bearer}`)
    expect(input.nested.password).toBe("synthetic-password-value")
  })
})

describe("internal session references", () => {
  const sessionId = "ses_0123456789abcdefghijklmnop"

  test("keeps Argus session references in structured tool metadata", () => {
    const input = {
      parentSessionId: sessionId,
      sessionId: sessionId,
      model: { modelID: "m", providerID: "p" },
    }
    expect(redactValue(input)).toEqual(input)
  })

  test("keeps session references in JSON and assignment text", () => {
    expect(redactText(`{"sessionId":"${sessionId}"}`)).toBe(`{"sessionId":"${sessionId}"}`)
    expect(redactText(`sessionID=${sessionId}`)).toBe(`sessionID=${sessionId}`)
  })

  test("still redacts env-style SESSION_ID values that are not internal references", () => {
    expect(redactValue({ SESSION_ID: "synthetic-opaque" })).toEqual({ SESSION_ID: "__REDACTED__" })
    expect(redactText("SESSION_ID=synthetic-value")).toBe("SESSION_ID=__REDACTED__")
    // A value that only looks similar to an internal id is still redacted.
    expect(redactText(`SESSION_ID=${sessionId}`)).toBe("SESSION_ID=__REDACTED__")
  })
})

describe("JSON-shaped content", () => {
  test("masks quoted JSON credential members and keeps the document shape", () => {
    expect(redactText('{"password":"synthetic-secret"}')).toBe('{"password":"__REDACTED__"}')
    expect(redactText('{"DB_PASSWORD":"synthetic-db-secret","user":"operator"}')).toBe(
      '{"DB_PASSWORD":"__REDACTED__","user":"operator"}',
    )
    expect(redactText('{"api_token":"synthetic-api-token"}')).toBe('{"api_token":"__REDACTED__"}')
  })

  test("masks unquoted credential members in JavaScript-shaped output", () => {
    expect(redactText('{"api_key": abc123}')).toBe('{"api_key": __REDACTED__}')
    expect(redactText('{"password": synthetic, "user": operator}')).toBe(
      '{"password": __REDACTED__, "user": operator}',
    )
  })

  test("masks nested credential objects", () => {
    expect(redactText('{"nested":{"credentials":{"password":"synthetic","username":"operator"}}}')).toBe(
      '{"nested":{"credentials":{"password":"__REDACTED__","username":"operator"}}}',
    )
    expect(redactText('{"list":[{"token":"synthetic"}]}')).toBe('{"list":[{"token":"__REDACTED__"}]}')
  })

  test("masks JSON inside an HTTP response body", () => {
    const response = 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"access_token":"synthetic","page":2}'
    expect(redactText(response)).toBe(
      'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"access_token":"__REDACTED__","page":2}',
    )
  })

  test("keeps ordinary JSON members and scalar types", () => {
    const text = '{"token_count":42,"user_id":7,"page":2,"status":200,"endpoint":"/v1/users/42"}'
    expect(redactText(text)).toBe(text)
    expect(detectSecrets(text)).toEqual([])
  })

  test("redacts access-bearing share URLs in text", () => {
    expect(redactText("see https://opncd.ai/share/Jsj3hNIW for details")).toBe(
      "see https://opncd.ai/share/__REDACTED_SHARE_TOKEN__ for details",
    )
  })
})

describe("structured credential keys", () => {
  const credentialKeys = [
    "DB_PASSWORD",
    "DB_PASS",
    "PGPASSWORD",
    "MYSQL_ROOT_PASSWORD",
    "REDIS_PASSWORD",
    "SMTP_PASS",
    "SMTP_PASSWORD",
    "API_TOKEN",
    "CLIENT_SECRET",
    "SECRET_KEY",
    "PRIVATE_KEY",
    "ACCESS_KEY",
    "REFRESH_TOKEN",
    "AUTH_TOKEN",
    "SESSION_ID",
  ]

  test("recognizes environment-style credential names", () => {
    for (const key of credentialKeys) expect(isSensitiveKey(key)).toBe(true)
  })

  test("does not treat ordinary identifiers as credentials", () => {
    for (const key of ["token_count", "user_id", "page", "status", "compass", "bypass", "keyboard", "public_key"]) {
      expect(isSensitiveKey(key)).toBe(false)
    }
  })

  test("masks each credential property in a structured payload", () => {
    for (const key of credentialKeys) {
      const output = redactValue({ [key]: "synthetic-opaque", endpoint: "/v1/users/42", status: 200 }) as Record<
        string,
        unknown
      >
      expect(output[key]).toBe("__REDACTED__")
      expect(output.endpoint).toBe("/v1/users/42")
      expect(output.status).toBe(200)
    }
  })

  test("does not mask ordinary structured identifiers", () => {
    const input = { token_count: 42, user_id: 7, page: 2, status: 200, endpoint: "/v1/users/42" }
    expect(redactValue(input)).toEqual(input)
  })

  test("sanitizes nested JSON credential fields inside error bodies", () => {
    const error = new Error("upstream failed")
    error.cause = { responseBody: '{"DB_PASSWORD":"synthetic-error-secret","status":500}' }
    const output = redactValue({ error }) as unknown as { error: { cause: { responseBody: string } } }
    expect(output.error.cause.responseBody).not.toContain("synthetic-error-secret")
    expect(output.error.cause.responseBody).toContain("__REDACTED__")
    expect(output.error.cause.responseBody).toContain("500")
  })
})
