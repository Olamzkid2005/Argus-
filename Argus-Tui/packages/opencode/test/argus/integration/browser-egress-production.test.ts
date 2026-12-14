/**
 * Production browser path: verifyCommand → managed confined browser.
 *
 * This exercises the real entry point the CLI calls, not the helper in
 * isolation. It creates a real engagement in the real store, runs the real
 * command with no engine override, and inspects the engine the verifier
 * actually received: it must be confined and attested, must be able to reach
 * the engagement target, must be unable to reach a different origin, and its
 * session must be gone once the command returns.
 */

import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import { execFileSync } from "node:child_process"
import { existsSync, mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

import { EngagementStore } from "../../../src/argus/engagement/store"
import type { PlaywrightEngine } from "../../../src/argus/browser/engine"
import type { VerificationRunner } from "../../../src/argus/browser/verifiers/runner"
import { Confidence, ProofStatus } from "../../../src/argus/shared/types"

import { findWorkersDir } from "../../../src/argus/browser/egress-bridge"

const workers = findWorkersDir()
if (!workers) throw new Error("the argus-workers checkout was not found")
const WORKERS: string = workers
// Resolve the interpreter the same way the bridge does. Hard-coding the venv
// fails wherever there is none (a worktree, or CI, which installs into the
// system interpreter).
const PYTHON = (() => {
  if (process.env.ARGUS_PYTHON) return process.env.ARGUS_PYTHON
  const venv = join(WORKERS, ".venv", "bin", "python")
  return existsSync(venv) ? venv : "python3"
})()

let dataDir: string
let store: EngagementStore
let inScope: ReturnType<typeof Bun.serve>
let outOfScope: ReturnType<typeof Bun.serve>
let outOfScopeHits = 0
const savedEnv: Record<string, string | undefined> = {}

function browserStatus(): string {
  const output = execFileSync(PYTHON, ["-m", "runtime.browser_egress", "report", "--json"], {
    cwd: WORKERS,
    encoding: "utf-8",
    env: { ...process.env },
    timeout: 15_000,
  })
  const report = JSON.parse(output) as {
    paths: Array<{ path: string; status: string }>
  }
  return report.paths.find((entry) => entry.path === "browser")?.status ?? "missing"
}

describe("production browser engagement", () => {
  beforeAll(() => {
    dataDir = mkdtempSync(join(tmpdir(), "argus-browser-production-"))
    savedEnv.ARGUS_DATA_DIR = process.env.ARGUS_DATA_DIR
    savedEnv.ARGUS_BROWSER_EGRESS_STATE_DIR = process.env.ARGUS_BROWSER_EGRESS_STATE_DIR
    savedEnv.ARGUS_ALLOW_INTERNAL_TARGETS = process.env.ARGUS_ALLOW_INTERNAL_TARGETS
    savedEnv.ARGUS_STRICT_EGRESS = process.env.ARGUS_STRICT_EGRESS
    process.env.ARGUS_DATA_DIR = dataDir
    process.env.ARGUS_BROWSER_EGRESS_STATE_DIR = join(dataDir, "egress-state")
    // The target is loopback; the operator opt-in is the same signal the rest
    // of the run carries for an explicitly authorised internal target.
    process.env.ARGUS_ALLOW_INTERNAL_TARGETS = "1"
    delete process.env.ARGUS_STRICT_EGRESS

    store = new EngagementStore(join(dataDir, "production.db"))
    inScope = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch: () => new Response("INSCOPE", { status: 200 }),
    })
    outOfScope = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch: () => {
        outOfScopeHits += 1
        return new Response("SENTINEL", { status: 200 })
      },
    })
  })

  afterAll(() => {
    inScope?.stop(true)
    outOfScope?.stop(true)
    for (const [key, value] of Object.entries(savedEnv)) {
      if (value === undefined) delete process.env[key]
      else process.env[key] = value
    }
    try {
      rmSync(dataDir, { recursive: true, force: true })
    } catch {
      // best effort on a temp directory
    }
  })

  test.skipIf(process.platform !== "darwin")(
    "verifyCommand launches through the attested boundary and stops it",
    async () => {
      const target = `http://127.0.0.1:${inScope.port}`
      const engagement = store.createEngagement(target, "assessment")
      const findingId = `find-production-${Date.now()}`
      store.saveFindings(engagement.id, [
        {
          id: findingId,
          title: "Exposed secret on the engagement target",
          severity: 3,
          confidence: 2,
          status: "PENDING",
          description: "GET / exposed a key",
          url: `${target}/`,
          tool: "secrets-scanner",
          subtype: "secrets",
          phase: "phase-1",
          created_at: new Date().toISOString(),
          updated_at: new Date().toISOString(),
        },
      ])

      const captured: PlaywrightEngine[] = []
      const runner = {
        async run(scenario: unknown) {
          const engine = (scenario as { engine: PlaywrightEngine }).engine
          captured.push(engine)
          expect(engine.egressEnforced).toBe(true)

          await engine.launch(true)
          const page = await engine.navigate(`${target}/`)
          expect(await page.textContent("body")).toContain("INSCOPE")

          // A different origin on the same loopback interface is not the
          // engagement target. It must not receive the request even though the
          // assessor process itself can reach it.
          await engine
            .navigate(`http://127.0.0.1:${outOfScope.port}/`)
            .catch(() => undefined)
          expect(outOfScopeHits).toBe(0)

          // Verifiers close the browser between steps. Relaunching must stay
          // on the same attested session instead of silently going unconfined.
          await engine.close()
          await engine.launch(true)
          expect(engine.egressEnforced).toBe(true)
          const again = await engine.navigate(`${target}/`)
          expect(await again.textContent("body")).toContain("INSCOPE")
          await engine.close()

          return {
            passed: false,
            proofStatus: ProofStatus.UNSUPPORTED,
            confidence: Confidence.INFORMATIONAL,
            confidenceScore: 0,
            summary: "production wiring probe",
            controls: [],
            evidence: [],
          }
        },
      }

      const collector = {
        shouldCapture: () => false,
        captureScreenshot: async () => null,
        saveRequest: async () => null,
        saveResponse: async () => null,
        createPackage: async () => null,
        pruneEngagement: async () => 0,
        checkStorageLimit: async () => true,
      }
      const credStore = {
        load: () => ({ roles: {} }),
        getAllCredentials: () => ({}),
        clear: () => undefined,
      }

      const { verifyCommand } = await import("../../../src/argus/commands/verify")
      const output = await verifyCommand(findingId, {
        storeOverride: store,
        credStoreOverride: credStore as never,
        collectorOverride: collector as never,
        runnerOverride: runner as unknown as VerificationRunner,
      })

      expect(output).toContain(findingId)
      expect(captured).toHaveLength(1)
      expect(captured[0].egressEnforced).toBe(false)
      expect(browserStatus()).not.toBe("ENFORCED")
    },
    180_000,
  )
})
