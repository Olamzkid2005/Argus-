import { describe, expect, test } from "bun:test"
import { PlaywrightEngine } from "../../../../src/argus/browser/engine"
import {
  BrowserEgressAttestationError,
  browserBoundaryEnforced,
  verifyBrowserEgress,
  type BrowserEgressAttestation,
} from "../../../../src/argus/browser/egress"

// --- unit-level honesty checks (no browser) --------------------------------


describe("browser egress attestation", () => {
  const base: BrowserEgressAttestation = {
    version: 1,
    run_id: "run",
    engagement_id: "eng",
    scope_fingerprint: "fp",
    proxy_url: "http://127.0.0.1:1234",
    proxy_attest_url: "http://127.0.0.1:1234/__argus_egress__/attest",
    proxy_token: "token",
    profile_dir: "/tmp/profile",
    executable_path: "/tmp/wrapper",
    launch_args: ["--proxy-server=http://127.0.0.1:1234"],
    seatbelt_profile_path: "/tmp/profile.sb",
    seatbelt_profile_sha256: "abc",
    browser_path: "/tmp/chrome",
    platform: "darwin",
    mechanism: "seatbelt + authorized proxy",
    checks: { journal: true, os_boundary: true, browser_started: true, proxy_traffic: true, attested: true },
    canary_nonce: "nonce",
    created_at: new Date().toISOString(),
    expires_at: new Date(Date.now() + 60_000).toISOString(),
    journal_backend: "sqlite",
    journal_path: "/tmp/journal.db",
    cdp_url: "",
    browser_pid: 42,
    observed_command_line: "/chrome --user-data-dir=/tmp/profile --proxy-server=x",
  }

  test("strict mode refuses to launch without an attested confined session", async () => {
    const before = process.env.ARGUS_STRICT_EGRESS
    process.env.ARGUS_STRICT_EGRESS = "1"
    try {
      const engine = new PlaywrightEngine({ allowedTargets: ["http://127.0.0.1:1"] })
      await expect(engine.launch(true)).rejects.toBeInstanceOf(BrowserEgressAttestationError)
    } finally {
      if (before === undefined) delete process.env.ARGUS_STRICT_EGRESS
      else process.env.ARGUS_STRICT_EGRESS = before
    }
  })

  test("an environment variable cannot attest enforcement", () => {
    const before = process.env.ARGUS_BROWSER_EGRESS_ENFORCED
    process.env.ARGUS_BROWSER_EGRESS_ENFORCED = "1"
    try {
      expect(browserBoundaryEnforced(null)).toBe(false)
      expect(browserBoundaryEnforced(undefined)).toBe(false)
    } finally {
      if (before === undefined) delete process.env.ARGUS_BROWSER_EGRESS_ENFORCED
      else process.env.ARGUS_BROWSER_EGRESS_ENFORCED = before
    }
  })

  test("an expired or incomplete attestation is not enforced", () => {
    expect(browserBoundaryEnforced({ ...base, expires_at: new Date(Date.now() - 1).toISOString() })).toBe(false)
    expect(browserBoundaryEnforced({ ...base, checks: { ...base.checks, os_boundary: false } })).toBe(false)
    expect(browserBoundaryEnforced({ ...base, checks: { ...base.checks, journal: false } })).toBe(false)
    expect(browserBoundaryEnforced({ ...base, checks: { ...base.checks, proxy_traffic: false } })).toBe(false)
    expect(browserBoundaryEnforced({ ...base, platform: "linux" })).toBe(false)
    expect(
      browserBoundaryEnforced({ ...base, platform: "linux", network_backend: "seatbelt" }),
    ).toBe(false)
    expect(
      browserBoundaryEnforced({ ...base, platform: "linux", network_backend: "netns" }),
    ).toBe(true)
    expect(browserBoundaryEnforced({ ...base, proxy_url: "http://10.0.0.5:1234" })).toBe(false)
  })

  test("live verification rejects a browser with the wrong profile or proxy", async () => {
    const request = async () => ({
      ok: true,
      status: 200,
      text: async () => JSON.stringify({ ...base, live: {} }),
    })
    await expect(
      verifyBrowserEgress(base, {
        commandLine: async () => "/chrome --user-data-dir=/tmp/other --proxy-server=x",
        fetch: request,
      }),
    ).rejects.toBeInstanceOf(BrowserEgressAttestationError)
    await expect(
      verifyBrowserEgress(base, {
        commandLine: async () => `/chrome --user-data-dir=${base.profile_dir}`,
        fetch: request,
      }),
    ).rejects.toBeInstanceOf(BrowserEgressAttestationError)
  })

  test("live verification rejects a proxy bound to another run or engagement", async () => {
    const commandLine = async () =>
      `/chrome --user-data-dir=${base.profile_dir} --proxy-server=http://127.0.0.1:1234`
    const respond = (payload: Record<string, unknown>) => async () => ({
      ok: true,
      status: 200,
      text: async () => JSON.stringify(payload),
    })
    await expect(
      verifyBrowserEgress(base, { commandLine, fetch: respond({ ...base, run_id: "other", live: {} }) }),
    ).rejects.toBeInstanceOf(BrowserEgressAttestationError)
    await expect(
      verifyBrowserEgress(base, { commandLine, fetch: respond({ ...base, engagement_id: "other", live: {} }) }),
    ).rejects.toBeInstanceOf(BrowserEgressAttestationError)
    await expect(
      verifyBrowserEgress(base, {
        commandLine,
        fetch: async () => {
          throw new Error("down")
        },
      }),
    ).rejects.toBeInstanceOf(BrowserEgressAttestationError)
  })
})
