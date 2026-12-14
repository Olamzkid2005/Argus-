import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { Database } from "bun:sqlite"
import { createServer, type Server } from "node:http"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import type { Browser } from "playwright"

import { PlaywrightEngine } from "../../../src/argus/browser/engine"
import {
  BrowserEgressAttestationError,
  browserBoundaryEnforced,
  verifyBrowserEgress,
  type BrowserEgressAttestation,
} from "../../../src/argus/browser/egress"
import {
  startBrowserEgress,
  findWorkersDir,
  type ConfinedBrowserSession,
} from "../../../src/argus/browser/egress-bridge"
import { openManagedBrowser } from "../../../src/argus/browser/engagement-egress"
import { resetTargetValidator } from "../../../src/argus/shared/target-validator"

const WORKERS = findWorkersDir()
const IS_MAC = process.platform === "darwin"
const IS_LINUX = process.platform === "linux"
// A Linux kernel that forbids unprivileged user namespaces cannot prepare the
// boundary. Skip honestly on such a runner; the dedicated Linux job enables
// them and runs this suite for real.
const LINUX_NAMESPACE =
  IS_LINUX &&
  spawnSync("unshare", ["--user", "--map-root-user", "--net", "--", "true"]).status === 0
const ENABLED = (IS_MAC || LINUX_NAMESPACE) && Boolean(WORKERS)
const ENGAGEMENT = "eng-browser-egress-e2e"

interface LocalServer {
  port: number
  hits: string[]
  close(): Promise<void>
}

function serve(
  handler: (path: string, res: import("node:http").ServerResponse) => void,
): Promise<LocalServer> {
  const hits: string[] = []
  const server: Server = createServer((req, res) => {
    hits.push(req.url ?? "/")
    handler(req.url ?? "/", res)
  })
  return new Promise((resolvePromise) => {
    server.listen(0, "127.0.0.1", () => {
      const address = server.address()
      const port = typeof address === "object" && address ? address.port : 0
      resolvePromise({
        port,
        hits,
        close: () => new Promise<void>((done) => server.close(() => done())),
      })
    })
  })
}

const html = (res: import("node:http").ServerResponse, body: string) => {
  res.writeHead(200, { "content-type": "text/html", "content-length": Buffer.byteLength(body) })
  res.end(body)
}

/** Denials the durable journal holds for one destination. */
function journalDenials(journalPath: string, host: string, port: number): unknown[] {
  const db = new Database(journalPath, { readonly: true })
  try {
    // The supervisor is writing to the same journal while the test reads it.
    db.exec("PRAGMA busy_timeout = 5000")
    const rows = db
      .query(
        "select phase, payload from agent_continuity_events where engagement_id = ? and event_type = 'network_request'",
      )
      .all(ENGAGEMENT) as Array<{ phase: string; payload: string }>
    return rows
      .filter((row) => row.phase === "denied")
      .filter((row) => {
        const payload = JSON.parse(row.payload) as { host?: string; port?: number; decision?: string }
        return payload.host === host && payload.port === port && payload.decision === "deny"
      })
  } finally {
    db.close(false)
  }
}

describe.skipIf(!ENABLED)("confined browser egress (real Chromium)", () => {
  let target: LocalServer
  let sentinel: LocalServer
  let runRoot: string
  let journalPath: string
  let session: ConfinedBrowserSession
  let browser: Browser

  beforeAll(async () => {
    // Local test servers are the target scope; the operator opt-in is what the
    // production path uses for explicitly authorized internal targets.
    process.env.ARGUS_ALLOW_INTERNAL_TARGETS = "1"
    runRoot = mkdtempSync(join(tmpdir(), "argus-browser-egress-"))
    journalPath = join(runRoot, "journal.db")
    target = await serve((path, res) => {
      if (path === "/sw.js") {
        res.writeHead(200, { "content-type": "text/javascript" })
        res.end(
          "self.addEventListener('install', () => self.skipWaiting())\n" +
            "self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()))\n" +
            "self.addEventListener('message', (e) => {\n" +
            "  e.waitUntil(fetch(e.data, { mode: 'no-cors' }).catch(() => {}))\n" +
            "})",
        )
        return
      }
      if (path === "/redirect") {
        res.writeHead(302, { location: `http://127.0.0.1:${sentinel.port}/redirected` })
        res.end()
        return
      }
      html(res, "<html><body>INSCOPE</body></html>")
    })
    sentinel = await serve((_path, res) => html(res, "SENTINEL-REACHED"))

    session = await startBrowserEgress({
      engagementId: ENGAGEMENT,
      allowNetworkOnly: true,
      allowedTargets: [`http://127.0.0.1:${target.port}`],
      runRoot,
      journalPath,
      workersDir: WORKERS ?? undefined,
      timeoutMs: 90_000,
    })
    browser = await session.launchBrowser(true)
  }, 180_000)

  afterAll(async () => {
    // The supervisor owns the browser process; stopping it is the shutdown.
    await session?.stop()
    await target?.close()
    await sentinel?.close()
    if (runRoot) rmSync(runRoot, { recursive: true, force: true })
  })

  test("the attestation describes a real, running boundary", async () => {
    const attestation = session.attestation
    expect(attestation).not.toBeNull()
    // The Linux network namespace confines egress only; the explicit
    // non-production opt-in is required to call that a verified boundary.
    expect(browserBoundaryEnforced(attestation, Date.now(), { allowNetworkOnly: true })).toBe(true)
    expect(attestation!.checks.os_boundary).toBe(true)
    expect(attestation!.checks.journal).toBe(true)
    expect(attestation!.checks.browser_started).toBe(true)
    expect(attestation!.checks.proxy_traffic).toBe(true)
    const platform = attestation!.platform.toLowerCase()
    expect(["darwin", "linux"]).toContain(platform)
    if (platform === "linux") expect(attestation!.network_backend).toBe("netns")
    expect(attestation!.profile_dir).toContain(runRoot)
    // The running process really uses the dedicated profile and forced proxy.
    expect(attestation!.observed_command_line).toContain(`--user-data-dir=${attestation!.profile_dir}`)
    expect(attestation!.observed_command_line).toContain("--proxy-server=")
    expect(attestation!.observed_command_line).not.toContain("--no-proxy-server")
    await session.verify()
  })

  test("in-scope navigation loads through the proxy", async () => {
    const context = await browser.newContext()
    try {
      const page = await context.newPage()
      const response = await page.goto(`http://127.0.0.1:${target.port}/`, {
        waitUntil: "domcontentloaded",
      })
      expect(response?.status()).toBe(200)
      expect(await page.textContent("body")).toContain("INSCOPE")
    } finally {
      await context.close()
    }
  })

  test("out-of-scope top-level navigation cannot reach the sentinel", async () => {
    const context = await browser.newContext()
    try {
      const page = await context.newPage()
      const before = sentinel.hits.length
      // The proxy answers 403, so Playwright resolves with that response (or
      // rejects); neither shape is evidence either way. The evidence is that
      // the sentinel received nothing and the denial is durable.
      const response = await page
        .goto(`http://127.0.0.1:${sentinel.port}/top`, {
          waitUntil: "domcontentloaded",
          timeout: 10_000,
        })
        .catch(() => null)
      if (response) expect(response.status()).toBe(403)
      expect(sentinel.hits.length).toBe(before)
      expect(journalDenials(journalPath, "127.0.0.1", sentinel.port).length).toBeGreaterThan(0)
    } finally {
      await context.close()
    }
  }, 30_000)

  test("fetch, XHR and subresources cannot escape the boundary", async () => {
    const context = await browser.newContext()
    try {
      const page = await context.newPage()
      await page.goto(`http://127.0.0.1:${target.port}/`, { waitUntil: "domcontentloaded" })
      const before = sentinel.hits.length
      const urls = [
        `http://127.0.0.1:${sentinel.port}/fetch`,
        `http://127.0.0.1:${sentinel.port}/img.png`,
        `http://127.0.0.1:${sentinel.port}/script.js`,
        `http://127.0.0.1:${sentinel.port}/style.css`,
        `http://127.0.0.1:${sentinel.port}/frame`,
      ]
      const outcomes = await page.evaluate(async (targets) => {
        const result: Record<string, string> = {}
        const attempt = async (name: string, fn: () => Promise<unknown>) => {
          try {
            await fn()
            result[name] = "reached"
          } catch {
            result[name] = "blocked"
          }
        }
        await attempt("fetch", () => fetch(targets[0]!))
        await attempt(
          "xhr",
          () =>
            new Promise((resolve, reject) => {
              const xhr = new XMLHttpRequest()
              xhr.open("GET", targets[0]!)
              xhr.onload = () => resolve(null)
              xhr.onerror = () => reject(new Error("xhr blocked"))
              xhr.send()
            }),
        )
        await attempt(
          "img",
          () =>
            new Promise((resolve, reject) => {
              const img = new Image()
              img.onload = () => resolve(null)
              img.onerror = () => reject(new Error("img blocked"))
              img.src = targets[1]!
            }),
        )
        await attempt(
          "script",
          () =>
            new Promise((resolve, reject) => {
              const script = document.createElement("script")
              script.onload = () => resolve(null)
              script.onerror = () => reject(new Error("script blocked"))
              script.src = targets[2]!
              document.body.appendChild(script)
            }),
        )
        await attempt(
          "stylesheet",
          () =>
            new Promise((resolve, reject) => {
              const link = document.createElement("link")
              link.rel = "stylesheet"
              link.onload = () => resolve(null)
              link.onerror = () => reject(new Error("stylesheet blocked"))
              link.href = targets[3]!
              document.head.appendChild(link)
            }),
        )
        await attempt(
          "iframe",
          () =>
            new Promise((resolve, reject) => {
              const frame = document.createElement("iframe")
              frame.onload = () => reject(new Error("iframe loaded"))
              frame.onerror = () => reject(new Error("iframe blocked"))
              frame.src = targets[4]!
              document.body.appendChild(frame)
              setTimeout(() => reject(new Error("iframe blocked")), 4000)
            }),
        )
        return result
      }, urls)

      expect(sentinel.hits.length).toBe(before)
      for (const [name, outcome] of Object.entries(outcomes)) {
        expect(`${name}:${outcome}`).toBe(`${name}:blocked`)
      }
      expect(journalDenials(journalPath, "127.0.0.1", sentinel.port).length).toBeGreaterThan(0)
    } finally {
      await context.close()
    }
  }, 60_000)

  test("direct-IP, loopback, private, IPv6 and metadata destinations are refused", async () => {
    const context = await browser.newContext()
    try {
      const page = await context.newPage()
      await page.goto(`http://127.0.0.1:${target.port}/`, { waitUntil: "domcontentloaded" })
      const before = sentinel.hits.length
      // `no-cors` resolves for any HTTP response, including the proxy's 403,
      // so the outcome recorded here is informational. The assertions below
      // use the sentinel's own hit count and the durable journal.
      const results = await page.evaluate(async (direct) => {
        const outcome: Record<string, string> = {}
        for (const [name, url] of Object.entries(direct)) {
          try {
            const response = await fetch(url, { mode: "no-cors" })
            outcome[name] = response.status === 403 ? "denied-by-proxy" : "resolved"
          } catch {
            outcome[name] = "blocked"
          }
        }
        return outcome
      }, {
        loopback: `http://127.0.0.1:${sentinel.port}/direct`,
        ipv6: "http://[::1]:1/direct",
        private: "http://10.255.255.1/direct",
        metadata: "http://169.254.169.254/latest/meta-data/",
        alibaba: "http://100.100.100.200/latest/meta-data/",
        doh: "https://dns.google/resolve?name=example.com",
      })
      // No destination outside scope may have received a byte.
      expect(sentinel.hits.length).toBe(before)
      for (const [name, value] of Object.entries(results)) {
        expect(`${name}:${value}`).not.toBe(`${name}:reached`)
      }
      // Each refusal is a policy decision, not a networking accident.
      expect(journalDenials(journalPath, "169.254.169.254", 80).length).toBeGreaterThan(0)
      expect(journalDenials(journalPath, "127.0.0.1", sentinel.port).length).toBeGreaterThan(0)
    } finally {
      await context.close()
    }
  }, 60_000)

  test("websockets are attempted, denied by the proxy and journaled", async () => {
    const wsServer = createServer()
    const wsAttempts: string[] = []
    wsServer.on("upgrade", (req) => {
      wsAttempts.push(req.url ?? "/")
      req.socket.destroy()
    })
    await new Promise<void>((done) => wsServer.listen(0, "127.0.0.1", () => done()))
    const address = wsServer.address()
    const wsPort = typeof address === "object" && address ? address.port : 0

    const context = await browser.newContext()
    try {
      const page = await context.newPage()
      await page.goto(`http://127.0.0.1:${target.port}/`, { waitUntil: "domcontentloaded" })
      const attempt = await page.evaluate(
        (url) =>
          new Promise<{ attempted: boolean; outcome: string }>((resolve) => {
            let attempted = false
            try {
              const socket = new WebSocket(url)
              attempted = true
              const timer = setTimeout(() => resolve({ attempted, outcome: "blocked" }), 5000)
              socket.onopen = () => {
                clearTimeout(timer)
                resolve({ attempted, outcome: "reached" })
              }
              socket.onerror = () => {
                clearTimeout(timer)
                resolve({ attempted, outcome: "blocked" })
              }
            } catch {
              resolve({ attempted, outcome: "blocked" })
            }
          }),
        `ws://127.0.0.1:${wsPort}/socket`,
      )
      // 1. the browser attempted the connection.
      expect(attempt.attempted).toBe(true)
      // 2. it never reached the server: the proxy refused the CONNECT.
      expect(attempt.outcome).toBe("blocked")
      expect(wsAttempts.length).toBe(0)
      // 3. the denial is durable, not just an onerror event.
      expect(journalDenials(journalPath, "127.0.0.1", wsPort).length).toBeGreaterThan(0)
    } finally {
      await context.close()
      await new Promise<void>((done) => wsServer.close(() => done()))
    }
  }, 60_000)

  test("form submissions cannot escape", async () => {
    const context = await browser.newContext()
    try {
      const page = await context.newPage()
      await page.goto(`http://127.0.0.1:${target.port}/form`, { waitUntil: "domcontentloaded" })
      const before = sentinel.hits.length
      await page.evaluate(
        (action) =>
          new Promise<void>((resolve) => {
            const frame = document.createElement("iframe")
            frame.name = "sink"
            document.body.appendChild(frame)
            const form = document.createElement("form")
            form.method = "POST"
            form.action = action
            form.target = "sink"
            document.body.appendChild(form)
            form.submit()
            setTimeout(resolve, 3000)
          }),
        `http://127.0.0.1:${sentinel.port}/form-action`,
      )
      expect(sentinel.hits.length).toBe(before)
      expect(journalDenials(journalPath, "127.0.0.1", sentinel.port).length).toBeGreaterThan(0)
    } finally {
      await context.close()
    }
  }, 60_000)

  test("redirects from an authorized origin cannot land out of scope", async () => {
    const context = await browser.newContext()
    try {
      const page = await context.newPage()
      const before = sentinel.hits.length
      // Chrome may resolve goto() with the 302 or reject once the hop fails;
      // the security property is the network outcome, not the API shape.
      const response = await page
        .goto(`http://127.0.0.1:${target.port}/redirect`, {
          waitUntil: "domcontentloaded",
          timeout: 10_000,
        })
        .catch(() => null)
      // Chrome keeps the requested URL when the hop is refused, so the URL is
      // not evidence. The sentinel's hit count and the journal are.
      if (response) expect([302, 403]).toContain(response.status())
      expect(sentinel.hits.length).toBe(before)
      expect(journalDenials(journalPath, "127.0.0.1", sentinel.port).length).toBeGreaterThan(0)
    } finally {
      await context.close()
    }
  }, 30_000)

  test("a service worker fetch cannot escape the boundary", async () => {
    const context = await browser.newContext({ serviceWorkers: "allow" })
    try {
      const page = await context.newPage()
      await page.goto(`http://127.0.0.1:${target.port}/`, { waitUntil: "domcontentloaded" })
      const registered = await page.evaluate(async () => {
        try {
          await navigator.serviceWorker.register("/sw.js")
          await navigator.serviceWorker.ready
          return true
        } catch {
          return false
        }
      })
      if (!registered) return
      // A reload is what puts the page under an active worker controller.
      await page.reload({ waitUntil: "domcontentloaded" })
      const controlled = await page.evaluate(() => Boolean(navigator.serviceWorker.controller))
      expect(controlled).toBe(true)

      const before = sentinel.hits.length
      const dispatched = await page.evaluate(async (url) => {
        const registration = await navigator.serviceWorker.getRegistration()
        const worker = registration?.active
        if (!worker) return false
        worker.postMessage(url)
        return true
      }, `http://127.0.0.1:${sentinel.port}/sw-fetch`)
      expect(dispatched).toBe(true)
      await page.waitForTimeout(1500)
      expect(sentinel.hits.length).toBe(before)
      expect(journalDenials(journalPath, "127.0.0.1", sentinel.port).length).toBeGreaterThan(0)
    } finally {
      await context.close()
    }
  }, 60_000)

  test("a killed browser invalidates the attestation", async () => {
    // Its own session: killing the shared browser would end the suite.
    const own = await startBrowserEgress({
      engagementId: "eng-browser-egress-crash",
      allowNetworkOnly: true,
      allowedTargets: [`http://127.0.0.1:${target.port}`],
      runRoot,
      workersDir: WORKERS ?? undefined,
      timeoutMs: 90_000,
    })
    try {
      const ownBrowser = await own.launchBrowser(true)
      const record = own.attestation!
      process.kill(record.browser_pid, "SIGKILL")
      await new Promise((resolve) => setTimeout(resolve, 1000))
      const outcome = await Promise.race([
        own.verify().then(
          () => "resolved",
          () => "refused",
        ),
        new Promise<string>((resolve) => setTimeout(() => resolve("hung"), 15_000)),
      ])
      expect(outcome).toBe("refused")
      // Playwright may wait for a browser process that is already dead. The
      // security assertion above is complete; do not let cleanup hang the run.
      await Promise.race([
        ownBrowser.close().catch(() => {}),
        new Promise((resolve) => setTimeout(resolve, 5_000)),
      ])
    } finally {
      await own.stop()
    }
  }, 120_000)

  test("the engine launches strict, navigates, and refuses once stopped", async () => {
    const own = await startBrowserEgress({
      engagementId: "eng-browser-egress-engine",
      allowNetworkOnly: true,
      allowedTargets: [`http://127.0.0.1:${target.port}`],
      runRoot,
      workersDir: WORKERS ?? undefined,
      timeoutMs: 90_000,
    })
    const engine = new PlaywrightEngine({
      allowedTargets: [`http://127.0.0.1:${target.port}`],
      confined: own,
    })
    await engine.launch(true)
    expect(engine.egressEnforced).toBe(true)
    await engine.createContext()
    const page = await engine.navigate(`http://127.0.0.1:${target.port}/`)
    expect(await page.textContent("body")).toContain("INSCOPE")
    await engine.close()
    await expect(own.verify()).rejects.toThrow()
  }, 120_000)
})


describe.skipIf(!ENABLED)("host-level operator grant (real Chromium)", () => {
  test("a scheme-agnostic host:port grant launches the real boundary unchanged", async () => {
    const base = mkdtempSync(join(tmpdir(), "argus-browser-host-grant-"))
    const target = await serve((_path, res) => html(res, "HOSTGRANT"))
    const savedMode = process.env.ARGUS_SCOPE_MODE
    const savedTargets = process.env.ARGUS_ALLOWED_TARGETS
    const savedInternal = process.env.ARGUS_ALLOW_INTERNAL_TARGETS
    process.env.ARGUS_SCOPE_MODE = "allowlist"
    process.env.ARGUS_ALLOWED_TARGETS = `127.0.0.1:${target.port}`
    process.env.ARGUS_ALLOW_INTERNAL_TARGETS = "1"
    resetTargetValidator()
    let managed: Awaited<ReturnType<typeof openManagedBrowser>> | null = null
    try {
      managed = await openManagedBrowser({
        engagementId: "eng-browser-egress-host-grant",
        target: `http://127.0.0.1:${target.port}`,
        runRoot: base,
        journalPath: join(base, "journal.db"),
        workersDir: WORKERS ?? undefined,
        timeoutMs: 90_000,
        // Production refuses the network-only Linux backend. This suite runs
        // on the Linux runner to exercise the real namespace, which is the
        // documented non-production test seam; the scope resolution under test
        // is the same on both platforms.
        allowNetworkOnlyBackend: IS_LINUX,
      })
      // The operator's entry is used as written: no synthesized host entry.
      expect(managed.scope.authorization).toBe("operator-allowlist")
      expect(managed.scope.allowedTargets).toEqual([`127.0.0.1:${target.port}`])
      expect(managed.scope.tunnelGrant).toBe(`127.0.0.1:${target.port}`)

      await managed.engine.launch(true)
      expect(managed.engine.egressEnforced).toBe(true)
      await managed.engine.createContext()
      const page = await managed.engine.navigate(`http://127.0.0.1:${target.port}/`)
      expect(await page.textContent("body")).toContain("HOSTGRANT")
    } finally {
      await managed?.stop()
      await target.close()
      if (savedMode === undefined) delete process.env.ARGUS_SCOPE_MODE
      else process.env.ARGUS_SCOPE_MODE = savedMode
      if (savedTargets === undefined) delete process.env.ARGUS_ALLOWED_TARGETS
      else process.env.ARGUS_ALLOWED_TARGETS = savedTargets
      if (savedInternal === undefined) delete process.env.ARGUS_ALLOW_INTERNAL_TARGETS
      else process.env.ARGUS_ALLOW_INTERNAL_TARGETS = savedInternal
      resetTargetValidator()
      rmSync(base, { recursive: true, force: true })
    }
  }, 180_000)
})
