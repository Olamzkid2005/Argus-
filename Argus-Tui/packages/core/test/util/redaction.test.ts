import { describe, expect, test } from "bun:test"
import { detectSecrets, isSensitiveKey, redactText, redactValue } from "../../src/util/redaction"

describe("redactText", () => {
  test("redacts authorization and proxy authorization headers", () => {
    expect(redactText("Authorization: Bearer synthetic-token-value")).toBe("Authorization: Bearer __REDACTED__")
    expect(redactText('"Proxy-Authorization": "Basic dXNlcjpwYXNz"')).toBe(
      '"Proxy-Authorization": "Basic __REDACTED__"',
    )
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
