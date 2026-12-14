/**
 * The OS-facing half of egress verification.
 *
 * `verifyBrowserEgress` may not trust a rendered string: it reads the managed
 * browser's argument vector from the process table (`/proc/<pid>/cmdline` on
 * Linux, `ps` elsewhere) and compares it token for token. These tests drive
 * that path against a real child process, so a regression in `defaultArgv`
 * (truncation, quoting, a stale fallback) fails here rather than in production.
 */

import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import { mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

import {
  BrowserEgressAttestationError,
  browserBoundaryEnforced,
  defaultArgv,
  defaultCommandLine,
  verifyBrowserEgress,
  type BrowserEgressAttestation,
} from "../../../../src/argus/browser/egress"

const NETNS = process.platform === "linux"
const PROXY_URL = "http://127.0.0.1:43219"

let dir = ""
let profile = ""
let child: ReturnType<typeof Bun.spawn> | undefined
let observed: string[] = []

/** Poll until the argument vector of the freshly spawned child is readable. */
async function waitForArgv(pid: number, token: string): Promise<string[]> {
  for (let attempt = 0; attempt < 50; attempt += 1) {
    const argv = await defaultArgv(pid)
    if (argv.includes(token)) return argv
    await new Promise((resolve) => setTimeout(resolve, 100))
  }
  return defaultArgv(pid)
}

function attestation(
  pid: number,
  overrides: Partial<BrowserEgressAttestation> = {},
): BrowserEgressAttestation {
  return {
    version: 2,
    run_id: "run-1",
    engagement_id: "eng-1",
    scope_fingerprint: "fp",
    slot_id: "slot-1",
    proxy_instance_id: "proxy-1",
    policy_version: "policy-v1",
    policy_expires_at: "",
    network_backend: NETNS ? "netns" : "seatbelt",
    proxy_url: PROXY_URL,
    proxy_attest_url: `${PROXY_URL}/__argus_egress__/attest`,
    proxy_token: "token",
    profile_dir: profile,
    executable_path: process.execPath,
    launch_args: [],
    seatbelt_profile_path: join(dir, "profile.sb"),
    seatbelt_profile_sha256: "abc",
    browser_path: process.execPath,
    platform: NETNS ? "linux" : "darwin",
    mechanism: NETNS ? "network namespace + authorized proxy" : "seatbelt + authorized proxy",
    checks: {
      journal: true,
      os_boundary: true,
      browser_started: true,
      proxy_alive: true,
      proxy_traffic: true,
      policy_active: true,
      identity: true,
      attested: true,
    },
    canary_nonce: "nonce",
    created_at: new Date().toISOString(),
    expires_at: new Date(Date.now() + 60_000).toISOString(),
    journal_backend: "sqlite",
    journal_path: join(dir, "journal.db"),
    cdp_url: "",
    browser_pid: pid,
    observed_command_line: observed.join(" "),
    boundary_class: "network+renderer",
    ...overrides,
  }
}

/** The live proxy answer that agrees with the observations of `record`. */
function agree(record: BrowserEgressAttestation, argv: readonly string[]) {
  return {
    ...record,
    live: {
      browser_command_line: argv.join(" "),
      browser_argv: [...argv],
      browser_pid: record.browser_pid,
    },
  }
}

function respond(payload: unknown, status = 200) {
  return async () => ({
    ok: status < 400,
    status,
    text: async () => JSON.stringify(payload),
  })
}

describe("browser egress process-table observation", () => {
  beforeAll(async () => {
    dir = mkdtempSync(join(tmpdir(), "argus-egress-argv-"))
    profile = join(dir, "profile")
    const script = join(dir, "hold.js")
    // A process that outlives the test and carries a Chrome-shaped argv.
    writeFileSync(script, "setTimeout(() => {}, 120000)\n")
    child = Bun.spawn(
      [
        process.execPath,
        script,
        `--user-data-dir=${profile}`,
        `--proxy-server=${PROXY_URL}`,
        "--no-first-run",
      ],
      { stdout: "ignore", stderr: "ignore" },
    )
    observed = await waitForArgv(child.pid, `--user-data-dir=${profile}`)
  }, 30_000)

  afterAll(async () => {
    try {
      child?.kill()
    } catch {
      // The child may already be gone.
    }
    if (dir) rmSync(dir, { recursive: true, force: true })
  })

  test("the argument vector is read from the OS as exact tokens", () => {
    expect(observed.length).toBeGreaterThanOrEqual(3)
    // Exactly one dedicated profile, and it is the exact path, not a prefix.
    expect(observed.filter((token) => token.startsWith("--user-data-dir="))).toEqual([
      `--user-data-dir=${profile}`,
    ])
    expect(observed.filter((token) => token.startsWith("--proxy-server="))).toEqual([
      `--proxy-server=${PROXY_URL}`,
    ])
  })

  test("the rendered command line is the joined argument vector", async () => {
    const pid = child!.pid
    expect(await defaultCommandLine(pid)).toBe((await defaultArgv(pid)).join(" "))
  })

  test("a real managed process is verified against the live proxy", async () => {
    const pid = child!.pid
    const record = attestation(pid)
    expect(browserBoundaryEnforced(record)).toBe(true)
    await expect(
      verifyBrowserEgress(record, { fetch: respond(agree(record, observed)) }),
    ).resolves.toBeUndefined()
  })

  test("a record naming a different profile is refused by the real process table", async () => {
    const pid = child!.pid
    // A prefix of the real profile is not the real profile.
    const record = attestation(pid, { profile_dir: `${profile}-evil` })
    expect(browserBoundaryEnforced(record)).toBe(true)
    await expect(
      verifyBrowserEgress(record, { fetch: respond(agree(record, observed)) }),
    ).rejects.toBeInstanceOf(BrowserEgressAttestationError)
  })

  test("the live proxy must report the pid of the process that was observed", async () => {
    const pid = child!.pid
    const record = attestation(pid)
    const payload = agree(record, observed)
    await expect(
      verifyBrowserEgress(record, {
        fetch: respond({
          ...payload,
          live: { ...payload.live, browser_pid: pid + 1 },
        }),
      }),
    ).rejects.toBeInstanceOf(BrowserEgressAttestationError)
  })

  test("a process that cannot be observed yields no argument vector", async () => {
    for (const pid of [0, -1, 2_000_000_000]) {
      await expect(defaultArgv(pid)).resolves.toEqual([])
      await expect(defaultCommandLine(pid)).resolves.toBe("")
    }
  })
})
