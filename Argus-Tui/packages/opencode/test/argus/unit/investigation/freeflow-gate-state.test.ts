import { afterEach, describe, expect, test } from "bun:test"
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import {
  loadAutoArgusBriefWithData,
  loadAutoArgusGateState,
} from "../../../../src/argus/prompt/auto-brief"
import { clearAutoBriefCache } from "../../../../src/argus/prompt/auto-brief-cache"

const binding = {
  engagementId: "eng-gate-state",
  target: "https://gate-state.example.test",
  boundAt: Date.now(),
  source: "freeform" as const,
}

const okBrief = {
  available: true,
  engagement_id: binding.engagementId,
  target: binding.target,
  verification: {
    available: true,
    total: 1,
    verified: 0,
    unverified: 1,
    confirmed_claims: 0,
    unverified_findings: [
      { id: "f-1", title: "SQL injection", severity: "HIGH", reason: "no proof" },
    ],
  },
  completion: {
    available: true,
    complete: false,
    status: "COMPLETED_WITH_GAPS",
    gaps: ["unverified candidates: 1 finding(s) remain PENDING"],
  },
}

const scratch = mkdtempSync(join(tmpdir(), "argus-gate-state-"))
const okScript = join(scratch, "ok-python.sh")
const failScript = join(scratch, "fail-python.sh")
writeFileSync(okScript, `#!/bin/sh\nprintf '%s' '${JSON.stringify(okBrief)}'\n`)
writeFileSync(failScript, "#!/bin/sh\necho 'brief lookup failed' >&2\nexit 1\n")
chmodSync(okScript, 0o755)
chmodSync(failScript, 0o755)

const keys = ["ARGUS_MODE", "ARGUS_AUTO_BRIEF", "ARGUS_PYTHON", "ARGUS_OBJECTIVE"] as const
const saved = new Map(keys.map((key) => [key, process.env[key]]))

function resetEnv() {
  process.env.ARGUS_MODE = "1"
  process.env.ARGUS_AUTO_BRIEF = "1"
  process.env.ARGUS_PYTHON = okScript
  process.env.ARGUS_OBJECTIVE = "Investigate the authorized target"
}

afterEach(() => {
  clearAutoBriefCache()
  resetEnv()
})

describe("authoritative free-flow gate state", () => {
  test("loads gate state when ARGUS_AUTO_BRIEF=0 (prompt enrichment disabled)", async () => {
    resetEnv()
    process.env.ARGUS_AUTO_BRIEF = "0"
    const promptBrief = await loadAutoArgusBriefWithData(binding, "authority-coordinator")
    expect(promptBrief.brief).toBeUndefined()
    const state = await loadAutoArgusGateState(binding, "authority-coordinator")
    expect(state.available).toBe(true)
    if (!state.available) return
    expect(state.brief.verification).toBeDefined()
  })

  test("fails closed when fresh brief retrieval fails after an earlier brief succeeded", async () => {
    resetEnv()
    const initial = await loadAutoArgusBriefWithData(binding, "authority-coordinator")
    expect(initial.brief).toBeDefined()
    process.env.ARGUS_PYTHON = failScript
    const state = await loadAutoArgusGateState(binding, "authority-coordinator")
    expect(state.available).toBe(false)
    if (state.available) return
    expect(state.reason).toContain("authoritative gate state unavailable")
  })

  test("fails closed when both initial and fresh brief retrieval fail", async () => {
    resetEnv()
    clearAutoBriefCache()
    process.env.ARGUS_PYTHON = failScript
    const initial = await loadAutoArgusBriefWithData(binding, "authority-coordinator")
    expect(initial.brief).toBeUndefined()
    const state = await loadAutoArgusGateState(binding, "authority-coordinator")
    expect(state.available).toBe(false)
  })

  test("never substitutes a stale cached brief after fresh retrieval fails", async () => {
    resetEnv()
    const initial = await loadAutoArgusBriefWithData(binding, "authority-coordinator")
    expect(initial.brief).toBeDefined()
    // Cache still holds the first brief; gate state must ignore it when a
    // fresh retrieval fails.
    process.env.ARGUS_PYTHON = failScript
    const state = await loadAutoArgusGateState(binding, "authority-coordinator")
    expect(state.available).toBe(false)
  })

  test("fails closed when gate state has no usable engagement binding or gate data", async () => {
    resetEnv()
    const noBinding = await loadAutoArgusGateState(undefined, "authority-coordinator")
    expect(noBinding.available).toBe(false)
    const missingTarget = await loadAutoArgusGateState(
      { ...binding, target: "" },
      "authority-coordinator",
    )
    expect(missingTarget.available).toBe(false)
  })

  test("fails closed when the brief omits verification/completion gate data", async () => {
    resetEnv()
    const missingDataScript = join(scratch, "missing-data-python.sh")
    writeFileSync(
      missingDataScript,
      `#!/bin/sh\nprintf '%s' '${JSON.stringify({ available: true })}'\n`,
    )
    chmodSync(missingDataScript, 0o755)
    process.env.ARGUS_PYTHON = missingDataScript
    const state = await loadAutoArgusGateState(binding, "authority-coordinator")
    expect(state.available).toBe(false)
  })
})

process.on("exit", () => {
  rmSync(scratch, { recursive: true, force: true })
  for (const key of keys) {
    const value = saved.get(key)
    if (value === undefined) delete process.env[key]
    else process.env[key] = value
  }
})
