import { describe, expect, test } from "bun:test"
import { PlaywrightEngine } from "../../../../src/argus/browser/engine"
import {
  BrowserEgressAttestationError,
  browserBoundaryEnforced,
  verifyBrowserEgress,
  type BrowserEgressAttestation,
} from "../../../../src/argus/browser/egress"

// --- V2 identity and adversarial verification ------------------------------

const COMMAND_LINE =
  "/chrome --user-data-dir=/tmp/profile --proxy-server=http://127.0.0.1:1234"

const base: BrowserEgressAttestation = {
  version: 2,
  run_id: "run-1",
  engagement_id: "eng-1",
  scope_fingerprint: "fp",
  slot_id: "slot-1",
  proxy_instance_id: "proxy-1",
  policy_version: "policy-v1",
  policy_expires_at: "",
  network_backend: "seatbelt",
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
  checks: {
    journal: true,
    os_boundary: true,
    browser_started: true,
    proxy_traffic: true,
    policy_active: true,
    identity: true,
    attested: true,
  },
  canary_nonce: "nonce",
  created_at: new Date().toISOString(),
  expires_at: new Date(Date.now() + 60_000).toISOString(),
  journal_backend: "sqlite",
  journal_path: "/tmp/journal.db",
  cdp_url: "",
  browser_pid: 42,
  observed_command_line: COMMAND_LINE,
}

const commandLine = async () => COMMAND_LINE

function livePayload(overrides: Record<string, unknown> = {}) {
  return { ...base, live: { browser_command_line: COMMAND_LINE }, ...overrides }
}

function respond(payload: unknown, status = 200) {
  return async () => ({
    ok: status < 400,
    status,
    text: async () => JSON.stringify(payload),
  })
}

function without(field: keyof BrowserEgressAttestation): BrowserEgressAttestation {
  const copy = { ...base } as Record<string, unknown>
  delete copy[field]
  return copy as unknown as BrowserEgressAttestation
}

describe("browser egress attestation V2", () => {
  test("a complete V2 identity is enforced", async () => {
    expect(browserBoundaryEnforced(base)).toBe(true)
    await expect(
      verifyBrowserEgress(base, { commandLine, fetch: respond(livePayload()) }),
    ).resolves.toBeUndefined()
  })

  test("a browser launch without confinement is refused with or without strict mode", async () => {
    const before = process.env.ARGUS_STRICT_EGRESS
    delete process.env.ARGUS_STRICT_EGRESS
    try {
      const engine = new PlaywrightEngine({ allowedTargets: ["http://127.0.0.1:1"] })
      await expect(engine.launch(true)).rejects.toBeInstanceOf(
        BrowserEgressAttestationError,
      )
    } finally {
      if (before === undefined) delete process.env.ARGUS_STRICT_EGRESS
      else process.env.ARGUS_STRICT_EGRESS = before
    }
  })

  test("the development-only unconfined path is refused in production", () => {
    const before = process.env.NODE_ENV
    process.env.NODE_ENV = "production"
    try {
      expect(
        () =>
          new PlaywrightEngine({
            allowedTargets: ["http://127.0.0.1:1"],
            developmentUnconfined: true,
          }),
      ).toThrow(BrowserEgressAttestationError)
    } finally {
      if (before === undefined) delete process.env.NODE_ENV
      else process.env.NODE_ENV = before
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

  for (const field of [
    "run_id",
    "engagement_id",
    "slot_id",
    "proxy_instance_id",
    "policy_version",
    "canary_nonce",
  ] as const) {
    test(`a missing ${field} in the attestation is refused`, async () => {
      const broken = without(field)
      expect(browserBoundaryEnforced(broken)).toBe(false)
      await expect(
        verifyBrowserEgress(broken, { commandLine, fetch: respond(livePayload()) }),
      ).rejects.toBeInstanceOf(BrowserEgressAttestationError)
      expect(
        browserBoundaryEnforced({ ...base, [field]: "" } as BrowserEgressAttestation),
      ).toBe(false)
    })

    test(`a missing ${field} in the live proxy response is refused`, async () => {
      const live = livePayload({ [field]: undefined })
      await expect(
        verifyBrowserEgress(base, { commandLine, fetch: respond(live) }),
      ).rejects.toBeInstanceOf(BrowserEgressAttestationError)
    })

    test(`a wrong ${field} in the live proxy response is refused`, async () => {
      const live = livePayload({ [field]: `other-${field}` })
      await expect(
        verifyBrowserEgress(base, { commandLine, fetch: respond(live) }),
      ).rejects.toBeInstanceOf(BrowserEgressAttestationError)
    })
  }

  test("a legacy version-1 attestation cannot satisfy V2", async () => {
    const legacy = { ...base, version: 1 } as unknown as BrowserEgressAttestation
    expect(browserBoundaryEnforced(legacy)).toBe(false)
    await expect(
      verifyBrowserEgress(legacy, { commandLine, fetch: respond(livePayload()) }),
    ).rejects.toBeInstanceOf(BrowserEgressAttestationError)
    await expect(
      verifyBrowserEgress(base, {
        commandLine,
        fetch: respond(livePayload({ version: 1 })),
      }),
    ).rejects.toBeInstanceOf(BrowserEgressAttestationError)
  })

  test("a proxy identity cannot change after initialization", async () => {
    await expect(
      verifyBrowserEgress(base, { commandLine, fetch: respond(livePayload()) }),
    ).resolves.toBeUndefined()
    await expect(
      verifyBrowserEgress(base, {
        commandLine,
        fetch: respond(livePayload({ proxy_instance_id: "proxy-2" })),
      }),
    ).rejects.toBeInstanceOf(BrowserEgressAttestationError)
    await expect(
      verifyBrowserEgress(base, {
        commandLine,
        fetch: respond(livePayload({ slot_id: "slot-2" })),
      }),
    ).rejects.toBeInstanceOf(BrowserEgressAttestationError)
  })

  test("a stale policy window or a missing policy check is refused", async () => {
    expect(
      browserBoundaryEnforced({
        ...base,
        checks: { ...base.checks, policy_active: false },
      }),
    ).toBe(false)
    expect(
      browserBoundaryEnforced({
        ...base,
        policy_expires_at: new Date(Date.now() - 1).toISOString(),
      }),
    ).toBe(false)
    await expect(
      verifyBrowserEgress(base, {
        commandLine,
        fetch: respond(livePayload({ checks: { ...base.checks, policy_active: false } })),
      }),
    ).rejects.toBeInstanceOf(BrowserEgressAttestationError)
    await expect(
      verifyBrowserEgress(base, {
        commandLine,
        fetch: respond(livePayload({ policy_expires_at: "2099-01-01T00:00:00.000Z" })),
      }),
    ).rejects.toBeInstanceOf(BrowserEgressAttestationError)
    await expect(
      verifyBrowserEgress(base, {
        commandLine,
        fetch: respond(livePayload({ network_backend: "none" })),
      }),
    ).rejects.toBeInstanceOf(BrowserEgressAttestationError)
  })

  test("a revoked policy, expired attestation, or unsupported platform is refused", async () => {
    await expect(
      verifyBrowserEgress(base, {
        commandLine,
        fetch: respond({ error: "revoked" }, 403),
      }),
    ).rejects.toBeInstanceOf(BrowserEgressAttestationError)
    expect(
      browserBoundaryEnforced({
        ...base,
        expires_at: new Date(Date.now() - 1).toISOString(),
      }),
    ).toBe(false)
    expect(browserBoundaryEnforced({ ...base, platform: "linux" })).toBe(false)
    expect(
      browserBoundaryEnforced({ ...base, platform: "linux", network_backend: "netns" }),
    ).toBe(true)
    expect(browserBoundaryEnforced({ ...base, platform: "win32" })).toBe(false)
  })

  test("a missing proxy response, command line, or identity check is refused", async () => {
    await expect(
      verifyBrowserEgress(base, {
        commandLine,
        fetch: async () => {
          throw new Error("proxy down")
        },
      }),
    ).rejects.toBeInstanceOf(BrowserEgressAttestationError)
    await expect(
      verifyBrowserEgress(base, { commandLine: async () => "", fetch: respond(livePayload()) }),
    ).rejects.toBeInstanceOf(BrowserEgressAttestationError)
    expect(
      browserBoundaryEnforced({ ...base, checks: { ...base.checks, identity: false } }),
    ).toBe(false)
    expect(
      browserBoundaryEnforced({ ...base, checks: { ...base.checks, os_boundary: false } }),
    ).toBe(false)
    expect(
      browserBoundaryEnforced({ ...base, proxy_url: "http://10.0.0.5:1234" }),
    ).toBe(false)
  })

  test("the live browser command line must still use the dedicated profile and proxy", async () => {
    await expect(
      verifyBrowserEgress(base, {
        commandLine: async () => "/chrome --user-data-dir=/tmp/other --proxy-server=x",
        fetch: respond(livePayload()),
      }),
    ).rejects.toBeInstanceOf(BrowserEgressAttestationError)
    await expect(
      verifyBrowserEgress(base, {
        commandLine: async () => `/chrome --user-data-dir=${base.profile_dir}`,
        fetch: respond(livePayload()),
      }),
    ).rejects.toBeInstanceOf(BrowserEgressAttestationError)
    await expect(
      verifyBrowserEgress(base, {
        commandLine: async () =>
          `/chrome --user-data-dir=${base.profile_dir} --proxy-server=x --no-proxy-server`,
        fetch: respond(livePayload()),
      }),
    ).rejects.toBeInstanceOf(BrowserEgressAttestationError)
  })
})
