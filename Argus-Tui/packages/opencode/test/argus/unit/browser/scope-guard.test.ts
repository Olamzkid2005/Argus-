/**
 * Browser scope guard: parsed-origin authorization for Playwright requests.
 *
 * Stage 3.2 item 2. A browser context carries the run's session (cookies,
 * injected `Authorization` headers), so every request it makes has to be
 * authorized: the navigation itself, subresources, iframes, popups, XHR and
 * redirect hops. Out-of-scope requests are aborted before the browser attaches
 * session data to them.
 */

import { describe, expect, test, mock, beforeEach } from "bun:test"

interface RoutedRequest {
  url: string
  navigation?: boolean
  headers?: Record<string, string>
}

const state = {
  goto: [] as string[],
  aborted: [] as string[],
  continued: [] as string[],
  routeHandler: null as ((route: any) => Promise<void>) | null,
  wsRouteHandler: null as ((ws: any) => Promise<void> | void) | null,
  wsConnected: [] as string[],
  wsClosed: [] as string[],
  contextOptions: {} as Record<string, unknown>,
}

function makeRoute(request: RoutedRequest) {
  return {
    request: () => ({
      url: () => request.url,
      isNavigationRequest: () => request.navigation ?? false,
      headers: () => request.headers ?? {},
    }),
    continue: async () => {
      state.continued.push(request.url)
    },
    abort: async (code?: string) => {
      state.aborted.push(`${request.url}|${code ?? ""}`)
    },
  }
}

mock.module("playwright", () => {
  const mockPage = {
    goto: async (url: string) => {
      state.goto.push(url)
      return { status: () => 200, headers: () => ({}) }
    },
    content: async () => "<html></html>",
    url: () => "https://example.com",
    screenshot: async () => Buffer.from("screenshot"),
    evaluate: async () => null,
    waitForTimeout: async () => {},
    viewportSize: () => ({ width: 1280, height: 800 }),
    mouse: { move: async () => {} },
  }

  const mockContext = {
    newPage: async () => mockPage,
    close: async () => {},
    addCookies: async () => {},
    setExtraHTTPHeaders: async () => {},
    addInitScript: async () => {},
    route: async (_pattern: string, handler: (route: any) => Promise<void>) => {
      state.routeHandler = handler
    },
    routeWebSocket: async (_pattern: string, handler: (ws: any) => Promise<void> | void) => {
      state.wsRouteHandler = handler
    },
  }

  const mockBrowser = {
    launch: async () => mockBrowser,
    newContext: async (options?: Record<string, unknown>) => {
      state.contextOptions = options ?? {}
      return mockContext
    },
    close: async () => {},
  }

  return { chromium: mockBrowser }
})

beforeEach(() => {
  state.goto = []
  state.aborted = []
  state.continued = []
  state.routeHandler = null
  state.wsRouteHandler = null
  state.wsConnected = []
  state.wsClosed = []
  state.contextOptions = {}
})

describe("parseOrigin", () => {
  test("normalizes scheme defaults and host case", async () => {
    const { parseOrigin } = await import("../../../../src/argus/browser/scope-guard")
    expect(parseOrigin("https://EXAMPLE.com./path")).toEqual({
      scheme: "https",
      host: "example.com",
      port: 443,
    })
    expect(parseOrigin("http://example.com").port).toBe(80)
    expect(parseOrigin("https://example.com:8443/x").port).toBe(8443)
  })

  test("rejects anything that is not an absolute http(s) URL", async () => {
    const { parseOrigin } = await import("../../../../src/argus/browser/scope-guard")
    for (const bad of [
      "",
      "   ",
      "example.com/path",
      "not a url",
      "//example.com/x",
      "javascript:alert(1)",
      "file:///etc/passwd",
      "ftp://example.com/",
      "https://user:pass@example.com/",
      "https://example.com:99999/",
    ]) {
      expect(() => parseOrigin(bad)).toThrow()
    }
  })
})

describe("IPv6 scope entries", () => {
  test("bracketed host and host:port entries parse and match", async () => {
    const { parseScopeRule, parseOrigin, ruleAuthorizes } = await import(
      "../../../../src/argus/browser/scope-guard"
    )
    const host = parseScopeRule("[2001:DB8::1]")
    expect(host).toEqual({
      kind: "host",
      entry: "[2001:DB8::1]",
      host: "[2001:db8::1]",
      port: null,
    })
    const hostPort = parseScopeRule("[2001:db8::1]:8443")
    expect(hostPort).toEqual({
      kind: "host",
      entry: "[2001:db8::1]:8443",
      host: "[2001:db8::1]",
      port: 8443,
    })
    expect(ruleAuthorizes(hostPort!, parseOrigin("https://[2001:db8::1]:8443/"))).toBe(true)
    expect(ruleAuthorizes(hostPort!, parseOrigin("https://[2001:db8::1]/"))).toBe(false)
    expect(ruleAuthorizes(host!, parseOrigin("http://[2001:db8::1]:8080/"))).toBe(true)
  })

  test("malformed brackets are rejected instead of guessed", async () => {
    const { parseScopeRule } = await import("../../../../src/argus/browser/scope-guard")
    for (const bad of [
      "[2001:db8::1",
      "[2001:db8::1]x",
      "[2001:db8::1]:",
      "[2001:db8::1]:99999",
      "*.[2001:db8::1]",
    ]) {
      expect(parseScopeRule(bad)).toBeNull()
    }
  })
})

describe("BrowserScope", () => {
  test("an origin entry does not authorize another scheme, port or sibling origin", async () => {
    const { BrowserScope } = await import("../../../../src/argus/browser/scope-guard")
    const scope = new BrowserScope(["https://example.com"])

    expect(scope.authorize("https://example.com/dashboard").authorized).toBe(true)
    expect(scope.authorize("http://example.com/dashboard").authorized).toBe(false)
    expect(scope.authorize("https://example.com:8443/dashboard").authorized).toBe(false)
    expect(scope.authorize("https://api.example.com/dashboard").authorized).toBe(false)
    expect(scope.authorize("https://example.com.evil.test/").authorized).toBe(false)
  })

  test("a host/port entry covers any scheme and path but not another port", async () => {
    const { BrowserScope } = await import("../../../../src/argus/browser/scope-guard")
    const scope = new BrowserScope(["example.com:8080"])

    expect(scope.authorize("http://example.com:8080/any/path").authorized).toBe(true)
    expect(scope.authorize("https://example.com:8080/").authorized).toBe(true)
    expect(scope.authorize("http://example.com:9090/any/path").authorized).toBe(false)
  })

  test("a wildcard entry matches exactly one label", async () => {
    const { BrowserScope } = await import("../../../../src/argus/browser/scope-guard")
    const scope = new BrowserScope(["*.example.com"])

    expect(scope.authorize("https://api.example.com/v1").authorized).toBe(true)
    expect(scope.authorize("https://deep.api.example.com/v1").authorized).toBe(false)
  })

  test("with no entries nothing is authorized until the run's origin is pinned", async () => {
    const { BrowserScope } = await import("../../../../src/argus/browser/scope-guard")
    const scope = new BrowserScope()

    expect(scope.authorize("https://example.com/").authorized).toBe(false)

    scope.pinOrigin("https://example.com/login")

    expect(scope.authorize("https://example.com/dashboard").authorized).toBe(true)
    expect(scope.authorize("https://example.com:8443/").authorized).toBe(false)
    expect(scope.authorize("https://evil.test/").authorized).toBe(false)
  })

  test("an unusable entry is recorded, not silently ignored", async () => {
    const { BrowserScope } = await import("../../../../src/argus/browser/scope-guard")
    const scope = new BrowserScope(["not a rule", "https://example.com"])

    expect(scope.rejectedEntries).toEqual(["not a rule"])
    expect(scope.entries).toEqual(["https://example.com"])
  })
})

describe("PlaywrightEngine scope enforcement", () => {
  test("navigate() refuses an out-of-scope URL without issuing a request", async () => {
    const { PlaywrightEngine } = await import("../../../../src/argus/browser/engine")
    const { BrowserScopeError } = await import("../../../../src/argus/browser/scope-guard")
    const engine = new PlaywrightEngine({ allowedTargets: ["https://example.com"], developmentUnconfined: true })
    await engine.launch()
    await engine.createContext()

    await expect(engine.navigate("https://evil.test/steal")).rejects.toThrow(BrowserScopeError)

    expect(state.goto).toEqual([])
    expect(engine.scopeViolations.some((v) => v.url === "https://evil.test/steal")).toBe(true)
    await engine.close()
  })

  test("navigate() allows the engagement origin", async () => {
    const { PlaywrightEngine } = await import("../../../../src/argus/browser/engine")
    const previous = process.env.ARGUS_STRICT_EGRESS
    // This test exercises the request-scope decision on the explicit
    // development-unconfined engine. Strict mode would (correctly) refuse that
    // engine, so pin the operator switch instead of inheriting the host's.
    process.env.ARGUS_STRICT_EGRESS = "0"
    const engine = new PlaywrightEngine({ allowedTargets: ["https://example.com"], developmentUnconfined: true })
    try {
      await engine.launch()
      await engine.createContext()

      await engine.navigate("https://example.com/dashboard")

      expect(state.goto).toEqual(["https://example.com/dashboard"])
    } finally {
      if (previous === undefined) delete process.env.ARGUS_STRICT_EGRESS
      else process.env.ARGUS_STRICT_EGRESS = previous
      await engine.close()
    }
  })

  test("with no configured entries nothing is authorized, not even the first navigation", async () => {
    const { PlaywrightEngine } = await import("../../../../src/argus/browser/engine")
    const engine = new PlaywrightEngine({ developmentUnconfined: true })
    await engine.launch()
    await engine.createContext()

    // A URL named by a finding or a redirect chain must not authorize itself
    // just by being navigated to first.
    await expect(engine.navigate("https://example.com/login")).rejects.toThrow()
    await expect(engine.navigate("https://api.example.com/v1")).rejects.toThrow()
    expect(state.goto).toEqual([])
    await engine.close()
  })

  test("the context guard aborts out-of-scope subresources before session headers are sent", async () => {
    const { PlaywrightEngine } = await import("../../../../src/argus/browser/engine")
    const engine = new PlaywrightEngine({ allowedTargets: ["https://example.com"], developmentUnconfined: true })
    await engine.launch()
    await engine.createContext()
    expect(state.routeHandler).not.toBeNull()

    // What a session-bearing page request looks like: the request would carry
    // the run's cookie and bearer header. It must never be continued.
    await state.routeHandler!(
      makeRoute({
        url: "https://cdn.evil.test/steal.js",
        headers: { cookie: "session=abc", authorization: "Bearer secret" },
      }),
    )

    expect(state.aborted).toEqual(["https://cdn.evil.test/steal.js|blockedbyclient"])
    expect(state.continued).toEqual([])
    expect(
      engine.scopeViolations.some(
        (v) => v.url === "https://cdn.evil.test/steal.js" && !v.navigation,
      ),
    ).toBe(true)
    await engine.close()
  })

  test("the guard continues in-scope requests and local data: URLs", async () => {
    const { PlaywrightEngine } = await import("../../../../src/argus/browser/engine")
    const engine = new PlaywrightEngine({ allowedTargets: ["https://example.com"], developmentUnconfined: true })
    await engine.launch()
    await engine.createContext()

    await state.routeHandler!(makeRoute({ url: "https://example.com/app.js" }))
    await state.routeHandler!(makeRoute({ url: "data:text/javascript,void(0)" }))

    expect(state.continued).toEqual(["https://example.com/app.js", "data:text/javascript,void(0)"])
    expect(state.aborted).toEqual([])
    await engine.close()
  })

  test("the guard aborts an out-of-scope main-frame redirect hop", async () => {
    const { PlaywrightEngine } = await import("../../../../src/argus/browser/engine")
    const engine = new PlaywrightEngine({ allowedTargets: ["https://example.com"], developmentUnconfined: true })
    await engine.launch()
    await engine.createContext()

    await state.routeHandler!(
      makeRoute({ url: "https://evil.test/landing", navigation: true }),
    )

    expect(state.aborted).toHaveLength(1)
    expect(engine.scopeViolations.at(-1)).toMatchObject({
      url: "https://evil.test/landing",
      navigation: true,
    })
    await engine.close()
  })

  test("warn mode records the violation but lets the request through", async () => {
    const { PlaywrightEngine } = await import("../../../../src/argus/browser/engine")
    const engine = new PlaywrightEngine({
      allowedTargets: ["https://example.com"],
      mode: "warn",
      developmentUnconfined: true,
    })
    await engine.launch()
    await engine.createContext()

    await state.routeHandler!(makeRoute({ url: "https://cdn.evil.test/x.js" }))

    expect(state.aborted).toEqual([])
    expect(state.continued).toEqual(["https://cdn.evil.test/x.js"])
    expect(engine.scopeViolations).toHaveLength(1)
    await engine.close()
  })
})

describe("PlaywrightEngine transport coverage", () => {
  test("file: and other unsupported schemes are aborted, not continued", async () => {
    const { PlaywrightEngine } = await import("../../../../src/argus/browser/engine")
    const engine = new PlaywrightEngine({ allowedTargets: ["https://example.com"], developmentUnconfined: true })
    await engine.launch()
    await engine.createContext()

    await state.routeHandler!(makeRoute({ url: "file:///etc/passwd" }))

    expect(state.continued).toEqual([])
    expect(state.aborted).toHaveLength(1)
    expect(state.aborted[0]).toContain("file:///etc/passwd")
    expect(engine.scopeViolations.at(-1)?.reason).toContain("unsupported scheme")
    await engine.close()
  })

  test("service workers are blocked in the browser context", async () => {
    const { PlaywrightEngine } = await import("../../../../src/argus/browser/engine")
    const engine = new PlaywrightEngine({ allowedTargets: ["https://example.com"], developmentUnconfined: true })
    await engine.launch()
    await engine.createContext()

    const options = state.contextOptions as Record<string, unknown>
    expect(options.serviceWorkers).toBe("block")
    await engine.close()
  })

  test("an unauthorized WebSocket handshake is closed without connecting", async () => {
    const { PlaywrightEngine } = await import("../../../../src/argus/browser/engine")
    const engine = new PlaywrightEngine({ allowedTargets: ["https://example.com"], developmentUnconfined: true })
    await engine.launch()
    await engine.createContext()

    const ws = state.wsRouteHandler
    expect(ws).not.toBeNull()
    const socket = {
      url: () => "wss://evil.test/socket",
      connectToServer: () => {
        state.wsConnected.push("evil")
      },
      close: async () => {
        state.wsClosed.push("evil")
      },
    }
    await ws!(socket)
    expect(state.wsConnected).toEqual([])
    expect(state.wsClosed).toEqual(["evil"])
    await engine.close()
  })

  test("an authorized WebSocket handshake connects", async () => {
    const { PlaywrightEngine } = await import("../../../../src/argus/browser/engine")
    const engine = new PlaywrightEngine({ allowedTargets: ["https://example.com"], developmentUnconfined: true })
    await engine.launch()
    await engine.createContext()

    const socket = {
      url: () => "wss://example.com/socket",
      connectToServer: () => {
        state.wsConnected.push("allowed")
      },
      close: async () => {
        state.wsClosed.push("allowed")
      },
    }
    await state.wsRouteHandler!(socket)
    expect(state.wsConnected).toEqual(["allowed"])
    expect(state.wsClosed).toEqual([])
    await engine.close()
  })
})

describe("strict egress", () => {
  test("strict mode refuses browser navigation without an OS-level boundary", async () => {
    const { PlaywrightEngine } = await import("../../../../src/argus/browser/engine")
    const engine = new PlaywrightEngine({ allowedTargets: ["https://example.com"], developmentUnconfined: true })
    await engine.launch()
    await engine.createContext()

    const previous = process.env.ARGUS_STRICT_EGRESS
    process.env.ARGUS_STRICT_EGRESS = "1"
    try {
      await expect(engine.navigate("https://example.com/login")).rejects.toThrow(
        /strict egress/,
      )
      expect(state.goto).toEqual([])
    } finally {
      if (previous === undefined) delete process.env.ARGUS_STRICT_EGRESS
      else process.env.ARGUS_STRICT_EGRESS = previous
      await engine.close()
    }
  })
})
