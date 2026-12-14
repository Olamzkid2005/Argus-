/**
 * Real concurrent browser slots on macOS.
 *
 * Five Chromium processes, five supervisors, five proxies, five profiles and
 * five different engagement scopes run at the same time. Each browser can
 * reach only its own origin; a browser that tries another slot's origin is
 * refused before the upstream server receives anything.
 *
 * This is the real-browser part of the concurrency evidence. The 100-slot
 * measurement is a proxy/authority load test because this host cannot run 100
 * Chromium processes without exhausting memory; the report states that
 * distinction.
 */

import { afterAll, describe, expect, test } from "bun:test"
import { execFileSync } from "node:child_process"
import { createServer, type Server } from "node:http"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import type { Browser } from "playwright"

import {
  findWorkersDir,
  startBrowserEgress,
  type ConfinedBrowserSession,
} from "../../../src/argus/browser/egress-bridge"

const WORKERS = findWorkersDir()
const ENABLED = process.platform === "darwin" && Boolean(WORKERS)
const SLOTS = 5

interface LocalServer {
  port: number
  hits: string[]
  close(): Promise<void>
}

/** All processes descended from the browser mains, with their resource use. */
function browserTree(pids: number[]): {
  count: number
  rssKb: number
  cpuPercent: number
} {
  const table = execFileSync("ps", ["-axo", "pid=,ppid=,rss=,pcpu="], {
    encoding: "utf-8",
  })
  const children = new Map<number, number[]>()
  const usage = new Map<number, { rss: number; cpu: number }>()
  for (const line of table.trim().split("\n")) {
    const [pidText, ppidText, rssText, cpuText] = line.trim().split(/\s+/)
    const pid = Number(pidText)
    const ppid = Number(ppidText)
    if (!Number.isInteger(pid) || !Number.isInteger(ppid)) continue
    usage.set(pid, { rss: Number(rssText) || 0, cpu: Number(cpuText) || 0 })
    const siblings = children.get(ppid) ?? []
    siblings.push(pid)
    children.set(ppid, siblings)
  }
  const seen = new Set<number>()
  const queue = [...pids]
  while (queue.length > 0) {
    const pid = queue.pop()!
    if (seen.has(pid)) continue
    seen.add(pid)
    queue.push(...(children.get(pid) ?? []))
  }
  let rssKb = 0
  let cpuPercent = 0
  for (const pid of seen) {
    const item = usage.get(pid)
    if (item) {
      rssKb += item.rss
      cpuPercent += item.cpu
    }
  }
  return { count: seen.size, rssKb, cpuPercent }
}

function serve(label: string): Promise<LocalServer> {
  const hits: string[] = []
  const server: Server = createServer((req, res) => {
    hits.push(req.url ?? "/")
    if ((req.url ?? "/") !== "/") {
      res.writeHead(404)
      res.end()
      return
    }
    const body = `INSCOPE-${label}`
    res.writeHead(200, {
      "content-type": "text/html",
      "content-length": Buffer.byteLength(body),
    })
    res.end(body)
  })
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const address = server.address()
      resolve({
        port: typeof address === "object" && address ? address.port : 0,
        hits,
        close: () => new Promise<void>((done) => server.close(() => done())),
      })
    })
  })
}

describe.skipIf(!ENABLED)("concurrent confined browser slots", () => {
  const servers: LocalServer[] = []
  const sessions: ConfinedBrowserSession[] = []
  const browsers: Browser[] = []
  let runRoot = ""

  afterAll(async () => {
    for (const browser of browsers) await browser.close().catch(() => {})
    for (const session of sessions) await session.stop().catch(() => {})
    for (const server of servers) await server.close().catch(() => {})
    if (runRoot) rmSync(runRoot, { recursive: true, force: true })
  })

  test("five real browsers keep their authorization separate", async () => {
    process.env.ARGUS_ALLOW_INTERNAL_TARGETS = "1"
    runRoot = mkdtempSync(join(tmpdir(), "argus-browser-slots-"))

    for (let index = 0; index < SLOTS; index += 1) {
      servers.push(await serve(`slot-${index}`))
    }

    for (let index = 0; index < SLOTS; index += 1) {
      sessions.push(
        await startBrowserEgress({
          engagementId: `eng-concurrent-${index}`,
          allowNetworkOnly: true,
          allowedTargets: [`http://127.0.0.1:${servers[index].port}`],
          runRoot,
          journalPath: join(runRoot, `journal-${index}.db`),
          workersDir: WORKERS ?? undefined,
          slotId: `slot-concurrent-${index}`,
          timeoutMs: 90_000,
        }),
      )
    }

    // All five Chromium processes start before any of them navigates.
    const launched = await Promise.all(sessions.map((session) => session.launchBrowser(true)))
    browsers.push(...launched)

    await Promise.all(
      browsers.map(async (browser, index) => {
        const page = await browser.newPage()
        try {
          await page.goto(`http://127.0.0.1:${servers[index].port}/`, {
            waitUntil: "domcontentloaded",
            timeout: 30_000,
          })
          expect(await page.textContent("body")).toContain(`INSCOPE-slot-${index}`)
        } finally {
          await page.close().catch(() => {})
        }
      }),
    )

    // Each browser tries the next slot's origin. That origin is not in its
    // policy, so the proxy refuses before any upstream connection.
    await Promise.all(
      browsers.map(async (browser, index) => {
        const other = (index + 1) % SLOTS
        const page = await browser.newPage()
        try {
          await page
            .goto(`http://127.0.0.1:${servers[other].port}/`, {
              waitUntil: "domcontentloaded",
              timeout: 15_000,
            })
            .catch(() => undefined)
        } finally {
          await page.close().catch(() => {})
        }
      }),
    )

    // Only each browser's own request reached its server.
    expect(servers.map((server) => server.hits.filter((path) => path === "/").length)).toEqual(
      [1, 1, 1, 1, 1],
    )

    const attestations = sessions.map((session) => session.attestation)
    for (const attestation of attestations) expect(attestation).not.toBeNull()
    const measured = browserTree(attestations.map((item) => item!.browser_pid))
    console.log(
      `[concurrency] browser processes=${measured.count} ` +
        `rss=${measured.rssKb}KiB cpu=${measured.cpuPercent.toFixed(1)}%`,
    )
    expect(measured.count).toBeGreaterThanOrEqual(SLOTS)
    expect(new Set(attestations.map((item) => item!.slot_id)).size).toBe(SLOTS)
    expect(new Set(attestations.map((item) => item!.proxy_instance_id)).size).toBe(SLOTS)
    expect(new Set(attestations.map((item) => new URL(item!.proxy_url).port)).size).toBe(
      SLOTS,
    )
    expect(
      attestations.map((item) => item!.slot_id).sort(),
    ).toEqual(Array.from({ length: SLOTS }, (_, index) => `slot-concurrent-${index}`).sort())
  }, 180_000)
})
