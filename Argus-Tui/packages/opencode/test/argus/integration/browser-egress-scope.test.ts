/**
 * A caller-supplied target override is a URL to verify, never a grant.
 *
 * Both production entry points pass their `targetUrl` override through
 * `resolveBrowserScope`, so the operator's allowlist decides before any browser
 * is opened. These tests drive the real commands with an override that the
 * allowlist does not contain and assert the run is refused before a session (or
 * even a browser process) exists.
 */

import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

import { EngagementStore } from "../../../src/argus/engagement/store"
import { WorkflowRunner } from "../../../src/argus/workflow-runner"
import { resetTargetValidator } from "../../../src/argus/shared/target-validator"
import { Confidence, Severity, type NormalizedFinding } from "../../../src/argus/shared/types"

const managed = ["ARGUS_SCOPE_MODE", "ARGUS_ALLOWED_TARGETS", "ARGUS_BLOCKED_TARGETS"]

let dataDir: string
let store: EngagementStore
const savedEnv: Record<string, string | undefined> = {}

function finding(id: string, url: string): NormalizedFinding {
  return {
    id,
    title: "Exposed secret",
    severity: Severity.CRITICAL,
    confidence: Confidence.MEDIUM,
    status: "PENDING",
    description: "GET / exposed a key",
    url,
    tool: "secrets-scanner",
    subtype: "secrets",
    phase: "phase-1",
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  }
}

function credStore() {
  return {
    load: () => ({ roles: {} }),
    getDefaultCredentials: () => null,
    getAllCredentials: () => ({}),
    clear: () => undefined,
  }
}

describe("browser scope and caller target overrides", () => {
  beforeAll(() => {
    dataDir = mkdtempSync(join(tmpdir(), "argus-browser-override-"))
    for (const key of managed) savedEnv[key] = process.env[key]
    process.env.ARGUS_SCOPE_MODE = "allowlist"
    process.env.ARGUS_ALLOWED_TARGETS = "other.example"
    delete process.env.ARGUS_BLOCKED_TARGETS
    resetTargetValidator()
    store = new EngagementStore(join(dataDir, "override.db"))
  })

  function resetScope(mode: string, targets: string) {
    process.env.ARGUS_SCOPE_MODE = mode
    process.env.ARGUS_ALLOWED_TARGETS = targets
    resetTargetValidator()
  }

  afterAll(() => {
    for (const [key, value] of Object.entries(savedEnv)) {
      if (value === undefined) delete process.env[key]
      else process.env[key] = value
    }
    resetTargetValidator()
    try {
      rmSync(dataDir, { recursive: true, force: true })
    } catch {
      // best effort on a temp directory
    }
  })

  test("verifyCommand cannot use targetUrl to bypass the allowlist", async () => {
    const engagement = store.createEngagement("http://app.example", "assessment")
    const id = `find-verify-override-${Date.now()}`
    store.saveFindings(engagement.id, [finding(id, "http://app.example")])

    const { verifyCommand } = await import("../../../src/argus/commands/verify")
    await expect(
      verifyCommand(id, {
        storeOverride: store,
        credStoreOverride: credStore() as never,
        targetUrl: "https://evil.example/login",
      }),
    ).rejects.toThrow(/not authorized by the operator's allowlist/)
  }, 30_000)

  test("WorkflowRunner.verifyEngagement cannot use targetUrl to bypass the allowlist", async () => {
    const engagement = store.createEngagement("http://app.example", "assessment")
    const id = `find-runner-override-${Date.now()}`
    store.saveFindings(engagement.id, [finding(id, "http://app.example")])

    const runner = new WorkflowRunner({ store, credStore: credStore() as never })
    await expect(
      runner.verifyEngagement(engagement.id, {
        targetUrl: "https://evil.example/login",
      }),
    ).rejects.toThrow(/not authorized by the operator's allowlist/)
  }, 30_000)

  test("an origin-only grant refuses the browser instead of widening to a host tunnel", async () => {
    resetScope("allowlist", "http://app.example")
    const engagement = store.createEngagement("http://app.example", "assessment")
    const id = `find-verify-origin-${Date.now()}`
    store.saveFindings(engagement.id, [finding(id, "http://app.example")])

    const { verifyCommand } = await import("../../../src/argus/commands/verify")
    await expect(
      verifyCommand(id, { storeOverride: store, credStoreOverride: credStore() as never }),
    ).rejects.toThrow(/scheme-agnostic grant/)
  }, 30_000)

  test("a caller override cannot widen an origin-only grant for the workflow runner", async () => {
    resetScope("allowlist", "http://app.example")
    const engagement = store.createEngagement("http://app.example", "assessment")
    const id = `find-runner-origin-${Date.now()}`
    store.saveFindings(engagement.id, [finding(id, "http://app.example")])

    const runner = new WorkflowRunner({ store, credStore: credStore() as never })
    await expect(
      runner.verifyEngagement(engagement.id, { targetUrl: "http://app.example" }),
    ).rejects.toThrow(/scheme-agnostic grant/)
  }, 30_000)
})
