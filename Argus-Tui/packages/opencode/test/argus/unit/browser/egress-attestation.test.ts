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
const COMMAND_ARGV = COMMAND_LINE.split(" ")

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
  proxy_finalize_url: "http://127.0.0.1:1234/__argus_egress__/finalize",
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
  journal_path: "/tmp/journal.db",
  cdp_url: "",
  browser_pid: 42,
  observed_command_line: COMMAND_LINE,
  boundary_class: "network+renderer",
}

const commandLine = async () => COMMAND_LINE
const observedArgv = (argv: readonly string[]) => async () => [...argv]

function livePayload(overrides: Record<string, unknown> = {}) {
  return {
    ...base,
    live: {
      browser_command_line: COMMAND_LINE,
      browser_argv: [...COMMAND_ARGV],
      browser_pid: base.browser_pid,
      requests_seen: 3,
      canary_hits: 1,
      proxy_started: true,
      policy_expires_at: base.policy_expires_at,
    },
    ...overrides,
  }
}

/** A live payload whose observations describe the given argument vector. */
function liveFor(argv: readonly string[], overrides: Record<string, unknown> = {}) {
  return livePayload({
    live: {
      browser_command_line: argv.join(" "),
      browser_argv: [...argv],
      browser_pid: base.browser_pid,
    },
    ...overrides,
  })
}

/** The same, for an attestation other than the Darwin fixture. */
function liveForRecord(
  record: BrowserEgressAttestation,
  argv: readonly string[],
): Record<string, unknown> {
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
    "scope_fingerprint",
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

  test("an unparseable or missing policy window is refused, an empty one is not", async () => {
    // A missing field is different from an explicitly empty window: only the
    // latter means "no expiry configured".
    expect(browserBoundaryEnforced(without("policy_expires_at"))).toBe(false)
    expect(browserBoundaryEnforced({ ...base, policy_expires_at: "" })).toBe(true)
    expect(browserBoundaryEnforced({ ...base, policy_expires_at: "not-a-date" })).toBe(
      false,
    )
    expect(
      browserBoundaryEnforced({ ...base, policy_expires_at: "2099-01-01T00:00:00.000Z" }),
    ).toBe(true)
    const future = new Date(Date.now() + 60_000).toISOString()
    expect(browserBoundaryEnforced({ ...base, policy_expires_at: future })).toBe(true)
    await expect(
      verifyBrowserEgress(base, { commandLine, fetch: respond(livePayload()) }),
    ).resolves.toBeUndefined()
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

// --- Boundary class --------------------------------------------------------

describe("browser egress boundary class", () => {
  test("a darwin boundary must prove the renderer containment class", async () => {
    expect(browserBoundaryEnforced(base)).toBe(true)
    expect(browserBoundaryEnforced({ ...base, boundary_class: "network+renderer" })).toBe(
      true,
    )
    expect(browserBoundaryEnforced(without("boundary_class"))).toBe(false)
    expect(browserBoundaryEnforced({ ...base, boundary_class: "" })).toBe(false)
    expect(browserBoundaryEnforced({ ...base, boundary_class: "renderer" })).toBe(false)
    // A Linux network namespace is never a Darwin renderer boundary, even if a
    // record claims both.
    expect(browserBoundaryEnforced({ ...base, boundary_class: "network-only" })).toBe(false)
    await expect(
      verifyBrowserEgress(without("boundary_class"), {
        commandLine,
        fetch: respond(livePayload()),
      }),
    ).rejects.toBeInstanceOf(BrowserEgressAttestationError)
    await expect(
      verifyBrowserEgress(
        { ...base, boundary_class: "network-only" },
        { commandLine, fetch: respond(livePayload()) },
      ),
    ).rejects.toBeInstanceOf(BrowserEgressAttestationError)
  })

  test("a linux netns boundary is only enforced with the renderer class", async () => {
    const netns = {
      ...base,
      platform: "linux",
      network_backend: "netns",
      // The namespace relay is on the namespace's own loopback.
      proxy_url: "http://127.0.0.1:9999",
      proxy_attest_url: "http://127.0.0.1:9999/__argus_egress__/attest",
    }
    expect(browserBoundaryEnforced({ ...netns, boundary_class: "network+renderer" })).toBe(
      true,
    )
    // `network-only` is a real boundary, but it does not contain a compromised
    // renderer, so production must refuse it.
    expect(browserBoundaryEnforced({ ...netns, boundary_class: "network-only" })).toBe(false)
    expect(browserBoundaryEnforced({ ...netns, boundary_class: "network+only" })).toBe(
      false,
    )
    expect(browserBoundaryEnforced({ ...netns, boundary_class: undefined })).toBe(false)
  })

  test("a linux attestation without the netns backend is refused", () => {
    expect(
      browserBoundaryEnforced({ ...base, platform: "linux", network_backend: "seatbelt" }),
    ).toBe(false)
    expect(
      browserBoundaryEnforced({ ...base, platform: "linux", network_backend: "" }),
    ).toBe(false)
  })
})

// --- Live checks -----------------------------------------------------------

describe("browser egress live checks", () => {
  const REQUIRED = [
    "attested",
    "policy_active",
    "journal",
    "os_boundary",
    "browser_started",
    "proxy_alive",
    "proxy_traffic",
    "identity",
  ] as const

  for (const name of REQUIRED) {
    test(`the ${name} check must hold at launch and live`, async () => {
      const broken = { ...base, checks: { ...base.checks, [name]: false } }
      expect(browserBoundaryEnforced(broken)).toBe(false)
      await expect(
        verifyBrowserEgress(broken, { commandLine, fetch: respond(livePayload()) }),
      ).rejects.toBeInstanceOf(BrowserEgressAttestationError)

      // A dropped key is a failure, never "unknown, allow".
      const missing = { ...base, checks: { ...base.checks } } as Record<string, unknown>
      delete (missing.checks as Record<string, boolean>)[name]
      expect(browserBoundaryEnforced(missing as unknown as BrowserEgressAttestation)).toBe(
        false,
      )

      await expect(
        verifyBrowserEgress(base, {
          commandLine,
          fetch: respond(livePayload({ checks: { ...base.checks, [name]: false } })),
        }),
      ).rejects.toBeInstanceOf(BrowserEgressAttestationError)
      // Every condition must be reported, not just the `attested` summary.
      await expect(
        verifyBrowserEgress(base, {
          commandLine,
          fetch: respond(livePayload({ checks: { attested: true } })),
        }),
      ).rejects.toBeInstanceOf(BrowserEgressAttestationError)
    })
  }

  test("a malformed live checks block is refused", async () => {
    for (const checks of [undefined, null, {}, "all-true", { attested: "true" }]) {
      await expect(
        verifyBrowserEgress(base, {
          commandLine,
          fetch: respond(livePayload({ checks })),
        }),
      ).rejects.toBeInstanceOf(BrowserEgressAttestationError)
    }
  })
})

// --- Live observations -----------------------------------------------------

describe("browser egress live observations", () => {
  test("a missing or empty live observation block is refused", async () => {
    for (const live of [undefined, null, {}, { browser_command_line: "" }, { browser_command_line: "  " }]) {
      await expect(
        verifyBrowserEgress(base, { commandLine, fetch: respond(livePayload({ live })) }),
      ).rejects.toBeInstanceOf(BrowserEgressAttestationError)
    }
  })

  test("a live command line that disagrees with the process table is refused", async () => {
    await expect(
      verifyBrowserEgress(base, {
        commandLine,
        fetch: respond(
          livePayload({
            live: {
              browser_command_line: "/chrome --user-data-dir=/tmp/profile --proxy-server=http://127.0.0.1:9999",
              browser_argv: [...COMMAND_ARGV],
              browser_pid: base.browser_pid,
            },
          }),
        ),
      }),
    ).rejects.toBeInstanceOf(BrowserEgressAttestationError)
  })

  test("the live browser pid must equal the attested pid", async () => {
    for (const pid of [base.browser_pid + 1, 0, -1, undefined, "42"]) {
      await expect(
        verifyBrowserEgress(base, {
          commandLine,
          fetch: respond(
            livePayload({
              live: {
                browser_command_line: COMMAND_LINE,
                browser_argv: [...COMMAND_ARGV],
                browser_pid: pid,
              },
            }),
          ),
        }),
      ).rejects.toBeInstanceOf(BrowserEgressAttestationError)
    }
  })

  test("a live argument vector must match the observed one exactly", async () => {
    const mutations: unknown[] = [
      // Different proxy port.
      [...COMMAND_ARGV.slice(0, -1), "--proxy-server=http://127.0.0.1:9999"],
      // Reordered tokens are a different vector.
      [...COMMAND_ARGV].reverse(),
      // Superset.
      [...COMMAND_ARGV, "--proxy-bypass-list=<-loopback>,*"],
      // Malformed payloads.
      "--user-data-dir=/tmp/profile",
      [],
      [1, 2, 3],
      [...COMMAND_ARGV, 7],
      { 0: "--user-data-dir=/tmp/profile" },
    ]
    for (const browser_argv of mutations) {
      await expect(
        verifyBrowserEgress(base, {
          commandLine,
          fetch: respond(
            livePayload({
              live: {
                browser_command_line: COMMAND_LINE,
                browser_argv,
                browser_pid: base.browser_pid,
              },
            }),
          ),
        }),
      ).rejects.toBeInstanceOf(BrowserEgressAttestationError)
    }
  })

  test("a matching live argument vector is accepted", async () => {
    await expect(
      verifyBrowserEgress(base, {
        commandLine,
        fetch: respond(livePayload()),
      }),
    ).resolves.toBeUndefined()
  })

  test("the live proxy must report the attested target scope", async () => {
    await expect(
      verifyBrowserEgress(base, {
        commandLine,
        fetch: respond(livePayload({ scope_fingerprint: undefined })),
      }),
    ).rejects.toBeInstanceOf(BrowserEgressAttestationError)
    await expect(
      verifyBrowserEgress(base, {
        commandLine,
        fetch: respond(livePayload({ scope_fingerprint: "" })),
      }),
    ).rejects.toBeInstanceOf(BrowserEgressAttestationError)
    await expect(
      verifyBrowserEgress(base, {
        commandLine,
        fetch: respond(livePayload({ scope_fingerprint: "other-fp" })),
      }),
    ).rejects.toBeInstanceOf(BrowserEgressAttestationError)
  })
})

// --- Argument vector verification ------------------------------------------

describe("browser egress argument vectors", () => {
  test("the observed argv is preferred over a rendered command line", async () => {
    await expect(
      verifyBrowserEgress(base, {
        argv: observedArgv(COMMAND_ARGV),
        // A rendered command line that would fail on its own is ignored when
        // the observer can supply exact tokens.
        commandLine: async () => "/chrome --user-data-dir=/tmp/profile",
        fetch: respond(livePayload()),
      }),
    ).resolves.toBeUndefined()
  })

  test("duplicate proxy arguments are refused", async () => {
    for (const extra of [
      "--proxy-server=http://127.0.0.1:1234",
      "--proxy-server=http://127.0.0.1:9999",
      "--proxy-server",
    ]) {
      const argv = [...COMMAND_ARGV, extra]
      await expect(
        verifyBrowserEgress(base, {
          argv: observedArgv(argv),
          fetch: respond(liveFor(argv)),
        }),
      ).rejects.toBeInstanceOf(BrowserEgressAttestationError)
    }
  })

  test("a profile directory prefix attack is refused", async () => {
    // Only the near-miss profile is present: the exact profile is missing.
    const evilOnly = [...COMMAND_ARGV]
    evilOnly[1] = `--user-data-dir=${base.profile_dir}-evil`
    await expect(
      verifyBrowserEgress(base, {
        argv: observedArgv(evilOnly),
        fetch: respond(liveFor(evilOnly)),
      }),
    ).rejects.toBeInstanceOf(BrowserEgressAttestationError)
    // The exact profile is present but a second, wider one follows it.
    const both = [...COMMAND_ARGV, `--user-data-dir=${base.profile_dir}-evil`]
    await expect(
      verifyBrowserEgress(base, {
        argv: observedArgv(both),
        fetch: respond(liveFor(both)),
      }),
    ).rejects.toBeInstanceOf(BrowserEgressAttestationError)
    // A bare flag supplies no value at all.
    const bare = [...COMMAND_ARGV, "--user-data-dir"]
    await expect(
      verifyBrowserEgress(base, {
        argv: observedArgv(bare),
        fetch: respond(liveFor(bare)),
      }),
    ).rejects.toBeInstanceOf(BrowserEgressAttestationError)
    // No profile at all.
    await expect(
      verifyBrowserEgress(base, {
        argv: observedArgv(COMMAND_ARGV.slice(0, 1).concat(COMMAND_ARGV.slice(2))),
        fetch: respond(liveFor(COMMAND_ARGV)),
      }),
    ).rejects.toBeInstanceOf(BrowserEgressAttestationError)
  })

  test("a widened proxy bypass list is refused", async () => {
    for (const bypass of [
      "--proxy-bypass-list=<-loopback>,*",
      "--proxy-bypass-list=*",
      "--proxy-bypass-list=",
      "--proxy-bypass-list",
    ]) {
      const argv = [...COMMAND_ARGV, bypass]
      await expect(
        verifyBrowserEgress(base, {
          argv: observedArgv(argv),
          fetch: respond(liveFor(argv)),
        }),
      ).rejects.toBeInstanceOf(BrowserEgressAttestationError)
    }
    // The one exact loopback-preserving bypass is still allowed.
    const allowed = [...COMMAND_ARGV, "--proxy-bypass-list=<-loopback>"]
    await expect(
      verifyBrowserEgress(base, {
        argv: observedArgv(allowed),
        fetch: respond(liveFor(allowed)),
      }),
    ).resolves.toBeUndefined()
  })

  test("a PAC script or auto-detected proxy is refused", async () => {
    for (const extra of [
      "--proxy-pac-url=http://127.0.0.1:1234/pac",
      "--proxy-pac-url",
      "--proxy-auto-detect",
      "--no-proxy-server",
    ]) {
      const argv = [...COMMAND_ARGV, extra]
      await expect(
        verifyBrowserEgress(base, {
          argv: observedArgv(argv),
          fetch: respond(liveFor(argv)),
        }),
      ).rejects.toBeInstanceOf(BrowserEgressAttestationError)
    }
  })

  test("the proxy argument must be the attested endpoint on darwin", async () => {
    for (const proxy of [
      "--proxy-server=http://127.0.0.1:9999",
      "--proxy-server=https://127.0.0.1:1234",
      "--proxy-server=socks5://127.0.0.1:1234",
      "--proxy-server",
    ]) {
      const argv = [...COMMAND_ARGV.slice(0, 2), proxy]
      await expect(
        verifyBrowserEgress(base, {
          argv: observedArgv(argv),
          fetch: respond(liveFor(argv)),
        }),
      ).rejects.toBeInstanceOf(BrowserEgressAttestationError)
    }
  })

  test("the proxy argument must be loopback http on a linux netns boundary", async () => {
    const netns: BrowserEgressAttestation = {
      ...base,
      platform: "linux",
      network_backend: "netns",
      proxy_url: "http://127.0.0.1:9999",
      proxy_attest_url: "http://127.0.0.1:9999/__argus_egress__/attest",
    }
    const profileArg = `--user-data-dir=${netns.profile_dir}`
    for (const proxy of [
      "--proxy-server=http://10.0.0.5:8080",
      "--proxy-server=https://127.0.0.1:9999",
      "--proxy-server=http://[::1]:9999",
      "--proxy-server",
    ]) {
      const argv = ["/chrome", profileArg, proxy]
      await expect(
        verifyBrowserEgress(netns, {
          argv: observedArgv(argv),
          fetch: respond(liveForRecord(netns, argv)),
        }),
      ).rejects.toBeInstanceOf(BrowserEgressAttestationError)
    }
    // The namespace relay on its own loopback is the expected shape.
    const allowed = ["/chrome", profileArg, "--proxy-server=http://127.0.0.1:43219"]
    await expect(
      verifyBrowserEgress(netns, {
        argv: observedArgv(allowed),
        fetch: respond(liveForRecord(netns, allowed)),
      }),
    ).resolves.toBeUndefined()
  })

  test("an empty, unreadable, or failing argv observation is refused", async () => {
    const cases: Array<(pid: number) => Promise<string[]>> = [
      async () => [],
      (async () => "not-an-array") as unknown as (pid: number) => Promise<string[]>,
      (async () => [1, 2]) as unknown as (pid: number) => Promise<string[]>,
      async () => {
        throw new Error("ps exploded")
      },
    ]
    for (const argv of cases) {
      await expect(
        verifyBrowserEgress(base, { argv, fetch: respond(livePayload()) }),
      ).rejects.toBeInstanceOf(BrowserEgressAttestationError)
    }
  })

  test("a non-string or failing command line observation is refused", async () => {
    const cases: Array<(pid: number) => Promise<string>> = [
      (async () => 42) as unknown as (pid: number) => Promise<string>,
      (async () => undefined) as unknown as (pid: number) => Promise<string>,
      (async () => ({ command: COMMAND_LINE })) as unknown as (
        pid: number,
      ) => Promise<string>,
      async () => {
        throw new Error("process table unavailable")
      },
    ]
    for (const commandLine of cases) {
      await expect(
        verifyBrowserEgress(base, { commandLine, fetch: respond(livePayload()) }),
      ).rejects.toBeInstanceOf(BrowserEgressAttestationError)
    }
  })
})

// --- Proxy endpoints -------------------------------------------------------

describe("browser egress proxy endpoints", () => {
  test("a non-loopback attestation endpoint is refused before any request", async () => {
    let requested = false
    const spy = async () => {
      requested = true
      return { ok: true, status: 200, text: async () => JSON.stringify(livePayload()) }
    }
    for (const proxy_attest_url of [
      "http://10.0.0.5:1234/__argus_egress__/attest",
      "https://127.0.0.1:1234/__argus_egress__/attest",
      "http://localhost:1234/__argus_egress__/attest",
      "http://169.254.169.254/latest/meta-data",
      "",
    ]) {
      const broken = { ...base, proxy_attest_url }
      expect(browserBoundaryEnforced(broken)).toBe(false)
      await expect(
        verifyBrowserEgress(broken, { commandLine, fetch: spy }),
      ).rejects.toBeInstanceOf(BrowserEgressAttestationError)
    }
    expect(requested).toBe(false)
  })

  test("a non-loopback finalize endpoint is refused", () => {
    expect(
      browserBoundaryEnforced({
        ...base,
        proxy_finalize_url: "http://10.0.0.5:1234/__argus_egress__/finalize",
      }),
    ).toBe(false)
    expect(
      browserBoundaryEnforced({
        ...base,
        proxy_finalize_url: "https://127.0.0.1:1234/__argus_egress__/finalize",
      }),
    ).toBe(false)
    // The launch descriptor carries it; an attestation that omits it is fine.
    expect(browserBoundaryEnforced(without("proxy_finalize_url"))).toBe(true)
    expect(browserBoundaryEnforced({ ...base, proxy_finalize_url: "" })).toBe(true)
    expect(browserBoundaryEnforced(base)).toBe(true)
  })
})
