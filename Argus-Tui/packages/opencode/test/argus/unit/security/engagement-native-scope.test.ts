/**
 * WS8 (A-F-08): native tools enforce the bound engagement's resolved scope.
 *
 * The Python authority (`tools.effective_scope.resolve_effective_scope`) is
 * the single source of truth for an engagement's authorization. These tests
 * cover the native runner's enforcement: allowlist domains and IP ranges,
 * deny-all/unavailable fail-closed behavior, blocked/SSRF precedence, child
 * environment propagation, and resolution through the real engagement store
 * and session binding.
 */
import { afterEach, describe, expect, test } from "bun:test"
import { Effect } from "effect"
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "fs"
import { tmpdir } from "os"
import { join } from "path"
import { Session } from "@/session/session"
import {
  checkShellDestination,
  resolveRegistryToolEngagement,
  runRegistryInvocation,
  type RegistryToolSpec,
  type ToolEngagementScope,
} from "@/tool/argus-tools"
import {
  createRunEngagement,
  resetRunEngagement,
} from "@/argus/engagement/run-context"
import {
  ENGAGEMENT_METADATA_KEY,
  lookupEngagementScope,
  resetSessionBindingCache,
  type SessionBindingStore,
} from "@/argus/engagement/session-binding"

const TARGET = "https://scope-a.example"
const ENV_FIXTURE = join(import.meta.dir, "..", "..", "fixtures", "env-dump.ts")

function spec(overrides: Partial<RegistryToolSpec> = {}): RegistryToolSpec {
  return {
    id: "scope-fixture",
    toolName: "scope-fixture",
    command: process.execPath,
    args: ["-e", "console.log('ok')"],
    params: [{ name: "target", flag: null }],
    timeoutMs: 30_000,
    requiredEnv: [],
    optionalEnv: [],
    dependencies: [],
    phases: ["recon"],
    risk: "low",
    findingsExitCodes: [],
    ...overrides,
  }
}

function allowlist(domains: string[], ipRanges: string[] = []): ToolEngagementScope {
  return {
    policy: "allowlist",
    source: "postgres_authorized_scope",
    authorized: true,
    domains,
    ipRanges,
    unscopedAllowed: false,
  }
}

function withEnv<T>(vars: Record<string, string | undefined>, run: () => T): T {
  const saved = new Map<string, string | undefined>()
  for (const [name, value] of Object.entries(vars)) {
    saved.set(name, process.env[name])
    if (value === undefined) delete process.env[name]
    else process.env[name] = value
  }
  const restore = () => {
    for (const [name, value] of saved) {
      if (value === undefined) delete process.env[name]
      else process.env[name] = value
    }
  }
  try {
    return run()
  } finally {
    restore()
  }
}

afterEach(() => {
  resetSessionBindingCache()
  resetRunEngagement()
})

describe("engagement-resolved native tool scope", () => {
  test("an explicit engagement allowlist authorizes its domains and refuses others", () => {
    const engagement = {
      engagementId: "ENG-scope-1",
      target: TARGET,
      scope: allowlist(["scope-a.example"]),
    }
    // A stale parent allowlist must not widen or replace the engagement scope.
    withEnv(
      {
        ARGUS_SCOPE_MODE: "allowlist",
        ARGUS_ALLOWED_TARGETS: "https://other.example",
      },
      () => {
        const allowed = runRegistryInvocation(spec(), { target: TARGET }, engagement)
        expect(allowed.success).toBe(true)
        expect(allowed.data).toContain("ok")

        const refused = runRegistryInvocation(
          spec(),
          { target: "https://outside.example" },
          { engagementId: "ENG-scope-1", target: TARGET, scope: allowlist(["scope-a.example"]) },
        )
        expect(refused.success).toBe(false)
        expect(refused.error).toContain("outside the engagement scope")
        expect(refused.error).toContain("scope-a.example")
        expect(refused.data).toBe("")
      },
    )
  })

  test("engagement IP ranges authorize matching addresses and refuse others", () => {
    const engagement = {
      engagementId: "ENG-scope-2",
      target: "http://10.20.5.4",
      scope: allowlist(["scope-a.example"], ["10.20.0.0/16"]),
    }
    const allowed = runRegistryInvocation(spec(), { target: "http://10.20.5.4" }, engagement)
    expect(allowed.success).toBe(true)
    expect(allowed.data).toContain("ok")

    const refused = runRegistryInvocation(
      spec(),
      { target: "http://10.21.5.4" },
      { ...engagement, target: "http://10.21.5.4" },
    )
    expect(refused.success).toBe(false)
    expect(refused.error).toContain("outside the engagement scope")
  })

  test("deny-all and unavailable authorities fail closed without spawning", () => {
    const denyAll: ToolEngagementScope = {
      policy: "deny_all",
      source: "deny_all",
      authorized: false,
      domains: [],
      ipRanges: [],
      unscopedAllowed: false,
    }
    const denied = runRegistryInvocation(spec(), { target: TARGET }, {
      engagementId: "ENG-scope-3",
      target: TARGET,
      scope: denyAll,
    })
    expect(denied.success).toBe(false)
    expect(denied.error).toContain("denies all targets")
    expect(denied.data).toBe("")

    const unavailable = runRegistryInvocation(spec(), { target: TARGET }, {
      engagementId: "ENG-scope-4",
      target: TARGET,
      scope: {
        policy: "deny_all",
        source: "authorization_unavailable",
        authorized: false,
        domains: [],
        ipRanges: [],
        unscopedAllowed: false,
        error: "authority offline",
      },
    })
    expect(unavailable.success).toBe(false)
    expect(unavailable.error).toContain("authorization_unavailable")
    expect(unavailable.error).toContain("authority offline")

    const empty = runRegistryInvocation(spec(), { target: TARGET }, {
      engagementId: "ENG-scope-5",
      target: TARGET,
      scope: allowlist([]),
    })
    expect(empty.success).toBe(false)
    expect(empty.error).toContain("empty allowlist")

    const mismatchedAuthorization = runRegistryInvocation(spec(), { target: TARGET }, {
      engagementId: "ENG-scope-6",
      target: TARGET,
      scope: { ...allowlist(["scope-a.example"]), authorized: false },
    })
    expect(mismatchedAuthorization.success).toBe(false)
    expect(mismatchedAuthorization.error).toContain("not authorized")
  })

  test("SSRF and blocked targets refuse even under unscoped or allowlisted scope", () => {
    const unscoped: ToolEngagementScope = {
      policy: "unscoped_override",
      source: "explicit_unscoped_override",
      authorized: true,
      domains: [],
      ipRanges: [],
      unscopedAllowed: true,
    }
    const ssrf = runRegistryInvocation(spec(), { target: "http://127.0.0.1:8080" }, {
      engagementId: "ENG-scope-7",
      target: "http://127.0.0.1:8080",
      scope: unscoped,
    })
    expect(ssrf.success).toBe(false)
    expect(ssrf.error).toContain("SSRF prevention")

    withEnv({ ARGUS_BLOCKED_TARGETS: "scope-a.example" }, () => {
      const blocked = runRegistryInvocation(spec(), { target: TARGET }, {
        engagementId: "ENG-scope-8",
        target: TARGET,
        scope: unscoped,
      })
      expect(blocked.success).toBe(false)
      expect(blocked.error).toContain("blocked pattern")
    })
  })

  test("the child receives the engagement scope instead of a stale parent allowlist", () => {
    const fixture = spec({ id: "scope-env-fixture", args: [ENV_FIXTURE] })
    withEnv(
      {
        ARGUS_SCOPE_MODE: "allowlist",
        ARGUS_ALLOWED_TARGETS: "https://other.example",
        ARGUS_ALLOW_UNSCOPED: "1",
      },
      () => {
        const result = runRegistryInvocation(fixture, { target: TARGET }, {
          engagementId: "ENG-scope-9",
          target: TARGET,
          scope: allowlist(["scope-a.example"], ["10.20.0.0/16"]),
        })
        expect(result.success).toBe(true)
        const env = (JSON.parse(result.data) as { env: Record<string, string> }).env
        expect(env["ARGUS_SCOPE_MODE"]).toBe("allowlist")
        expect(env["ARGUS_ALLOWED_TARGETS"]).toContain("scope-a.example")
        expect(env["ARGUS_ALLOWED_TARGETS"]).toContain("10.20.0.0/16")
        expect(env["ARGUS_ALLOWED_TARGETS"]).not.toContain("other.example")
        expect(env["ARGUS_ALLOW_UNSCOPED"]).toBeUndefined()
      },
    )
  })

  test("an engagement-bound shell request fails closed when the scope lookup is missing", () => {
    const scratch = mkdtempSync(join(tmpdir(), "argus-scope-missing-"))
    const fakePython = join(scratch, "lookup-missing.sh")
    writeFileSync(fakePython, "#!/bin/sh\nprintf '%s\\n' '{\"found\":false}'\n", { mode: 0o755 })
    chmodSync(fakePython, 0o755)
    const envKeys = ["ARGUS_PYTHON", "ARGUS_SCOPE_MODE", "ARGUS_ALLOWED_TARGETS", "ARGUS_DATA_DIR"]
    const previous = Object.fromEntries(envKeys.map((key) => [key, process.env[key]]))
    try {
      process.env.ARGUS_PYTHON = fakePython
      process.env.ARGUS_DATA_DIR = join(scratch, "data")
      // The ambient operator allowlist would authorize this destination. A
      // bound request must still fail closed because its engagement scope is
      // missing.
      process.env.ARGUS_SCOPE_MODE = "allowlist"
      process.env.ARGUS_ALLOWED_TARGETS = "scope-a.example"
      resetSessionBindingCache()
      const shell = checkShellDestination(TARGET, { engagementId: "ENG-missing-lookup" })
      expect(shell.ok).toBe(false)
      if (!shell.ok) {
        expect(shell.reason).toContain("does not exist in the engagement store")
        expect(shell.reason).toContain("shell and webfetch require an explicit allowlist")
      }
      const native = runRegistryInvocation(spec(), { target: TARGET }, {
        engagementId: "ENG-missing-lookup",
        target: TARGET,
      })
      expect(native.success).toBe(false)
      expect(native.error).toContain("does not exist in the engagement store")
      expect(native.error).toContain("denies all targets")
      expect(native.data).toBe("")
    } finally {
      for (const key of envKeys) {
        const value = previous[key]
        if (value === undefined) delete process.env[key]
        else process.env[key] = value
      }
      resetSessionBindingCache()
      rmSync(scratch, { recursive: true, force: true })
    }
  })

  test("an engagement-bound shell request fails closed when the scope lookup is unavailable", () => {
    const envKeys = ["ARGUS_PYTHON", "ARGUS_SCOPE_MODE", "ARGUS_ALLOWED_TARGETS", "ARGUS_DATA_DIR"]
    const previous = Object.fromEntries(envKeys.map((key) => [key, process.env[key]]))
    try {
      process.env.ARGUS_PYTHON = "/nonexistent/argus-python-for-scope-test"
      process.env.ARGUS_DATA_DIR = "/tmp/argus-scope-unavailable-test"
      process.env.ARGUS_SCOPE_MODE = "allowlist"
      process.env.ARGUS_ALLOWED_TARGETS = "scope-a.example"
      resetSessionBindingCache()
      const shell = checkShellDestination(TARGET, { engagementId: "ENG-unavailable-lookup" })
      expect(shell.ok).toBe(false)
      if (!shell.ok) {
        expect(shell.reason).toContain("authorization_unavailable")
        expect(shell.reason).toContain("shell and webfetch require an explicit allowlist")
      }
      const native = runRegistryInvocation(spec(), { target: TARGET }, {
        engagementId: "ENG-unavailable-lookup",
        target: TARGET,
      })
      expect(native.success).toBe(false)
      expect(native.error).toContain("authorization_unavailable")
      expect(native.data).toBe("")
    } finally {
      for (const key of envKeys) {
        const value = previous[key]
        if (value === undefined) delete process.env[key]
        else process.env[key] = value
      }
      resetSessionBindingCache()
    }
  })

  test("a real engagement store record without scope is deny-all for native tools", () => {
    const scratch = mkdtempSync(join(tmpdir(), "argus-engagement-scope-"))
    const envKeys = [
      "ARGUS_RUN_DB",
      "ARGUS_SPEC_DB",
      "ARGUS_CONTINUITY_DB",
      "ARGUS_LOCAL_DB",
      "ARGUS_DATA_DIR",
      "ARGUS_LOCAL_MODE",
      "ARGUS_PYTHON",
      "ARGUS_SCOPE_MODE",
      "ARGUS_ALLOWED_TARGETS",
      "ARGUS_ALLOW_UNSCOPED",
      "DATABASE_URL",
    ]
    const previous = Object.fromEntries(envKeys.map((key) => [key, process.env[key]]))
    try {
      for (const key of envKeys) delete process.env[key]
      process.env.ARGUS_RUN_DB = join(scratch, "engagements.db")
      process.env.ARGUS_DATA_DIR = join(scratch, "data")
      process.env.ARGUS_LOCAL_MODE = "1"
      resetSessionBindingCache()
      resetRunEngagement()
      const created = createRunEngagement("https://scope-store.example")
      expect(created).toBeDefined()
      const engagementId = created!.engagementId

      const lookup = lookupEngagementScope(engagementId)
      expect(lookup.status).toBe("found")
      if (lookup.status === "found") {
        expect(lookup.scope?.policy).toBe("deny_all")
        expect(lookup.scope?.authorized).toBe(false)
      }

      const refused = runRegistryInvocation(spec(), { target: "https://scope-store.example" }, {
        engagementId,
        target: "https://scope-store.example",
      })
      expect(refused.success).toBe(false)
      expect(refused.error).toContain("outside the engagement scope")
      expect(refused.error).toContain("deny_all")

      process.env.ARGUS_SCOPE_MODE = "allowlist"
      process.env.ARGUS_ALLOWED_TARGETS = "scope-store.example"
      resetSessionBindingCache()
      const allowed = runRegistryInvocation(spec(), { target: "https://scope-store.example" }, {
        engagementId,
        target: "https://scope-store.example",
      })
      expect(allowed.success).toBe(true)
      expect(allowed.data).toContain("ok")
    } finally {
      for (const key of envKeys) {
        const value = previous[key]
        if (value === undefined) delete process.env[key]
        else process.env[key] = value
      }
      resetSessionBindingCache()
      resetRunEngagement()
      rmSync(scratch, { recursive: true, force: true })
    }
  })

  test("shell egress enforces the engagement-resolved scope rather than a changed env", () => {
    const scratch = mkdtempSync(join(tmpdir(), "argus-engagement-shell-scope-"))
    const envKeys = [
      "ARGUS_RUN_DB",
      "ARGUS_SPEC_DB",
      "ARGUS_CONTINUITY_DB",
      "ARGUS_LOCAL_DB",
      "ARGUS_DATA_DIR",
      "ARGUS_LOCAL_MODE",
      "ARGUS_PYTHON",
      "ARGUS_SCOPE_MODE",
      "ARGUS_ALLOWED_TARGETS",
      "ARGUS_ALLOW_UNSCOPED",
      "DATABASE_URL",
    ]
    const previous = Object.fromEntries(envKeys.map((key) => [key, process.env[key]]))
    try {
      for (const key of envKeys) delete process.env[key]
      process.env.ARGUS_RUN_DB = join(scratch, "engagements.db")
      process.env.ARGUS_DATA_DIR = join(scratch, "data")
      process.env.ARGUS_LOCAL_MODE = "1"
      process.env.ARGUS_SCOPE_MODE = "allowlist"
      process.env.ARGUS_ALLOWED_TARGETS = "scope-shell.example"
      resetSessionBindingCache()
      resetRunEngagement()
      const created = createRunEngagement("https://scope-shell.example")
      expect(created).toBeDefined()
      const engagementId = created!.engagementId
      const resolved = lookupEngagementScope(engagementId)
      expect(resolved.status).toBe("found")
      if (resolved.status === "found") expect(resolved.scope?.domains).toContain("scope-shell.example")

      process.env.ARGUS_ALLOWED_TARGETS = "other.example"
      const allowed = checkShellDestination("https://scope-shell.example", { engagementId })
      expect(allowed.ok).toBe(true)
      const refused = checkShellDestination("https://other.example", { engagementId })
      expect(refused.ok).toBe(false)
      if (!refused.ok) expect(refused.reason).toContain("outside the engagement scope")
    } finally {
      for (const key of envKeys) {
        const value = previous[key]
        if (value === undefined) delete process.env[key]
        else process.env[key] = value
      }
      resetSessionBindingCache()
      resetRunEngagement()
      rmSync(scratch, { recursive: true, force: true })
    }
  })

  test("session binding resolution attaches the engagement-resolved scope", async () => {
    const scratch = mkdtempSync(join(tmpdir(), "argus-engagement-session-scope-"))
    const envKeys = [
      "ARGUS_RUN_DB",
      "ARGUS_SPEC_DB",
      "ARGUS_CONTINUITY_DB",
      "ARGUS_LOCAL_DB",
      "ARGUS_DATA_DIR",
      "ARGUS_LOCAL_MODE",
      "ARGUS_PYTHON",
      "ARGUS_SCOPE_MODE",
      "ARGUS_ALLOWED_TARGETS",
      "ARGUS_ALLOW_UNSCOPED",
      "DATABASE_URL",
    ]
    const previous = Object.fromEntries(envKeys.map((key) => [key, process.env[key]]))
    try {
      for (const key of envKeys) delete process.env[key]
      process.env.ARGUS_RUN_DB = join(scratch, "engagements.db")
      process.env.ARGUS_DATA_DIR = join(scratch, "data")
      process.env.ARGUS_LOCAL_MODE = "1"
      resetSessionBindingCache()
      resetRunEngagement()
      const target = "https://scope-session.example"
      const created = createRunEngagement(target)
      expect(created).toBeDefined()
      const engagementId = created!.engagementId

      const sessions = {
        get: () =>
          Effect.succeed({
            metadata: {
              [ENGAGEMENT_METADATA_KEY]: {
                engagementId,
                target,
                boundAt: Date.now(),
                source: "assess",
              },
            },
          }),
        setMetadata: () => Effect.succeed(undefined),
      } as unknown as SessionBindingStore

      process.env.ARGUS_SCOPE_MODE = "allowlist"
      process.env.ARGUS_ALLOWED_TARGETS = "scope-session.example"
      resetSessionBindingCache()
      const resolved = await Effect.runPromise(
        resolveRegistryToolEngagement("ses_scope_test" as never, spec(), { target }).pipe(
          Effect.provideService(Session.Service, sessions as never),
        ),
      )
      expect(resolved.ok).toBe(true)
      if (!resolved.ok) return
      expect(resolved.binding.scope?.policy).toBe("allowlist")
      expect(resolved.binding.scope?.source).toBe("environment_allowlist")
      expect(resolved.binding.scope?.domains).toContain("scope-session.example")

      // The resolved binding's own scope stays authoritative even when the
      // process environment changes: its own target still runs, while a target
      // the changed env would allow is refused by the binding's scope.
      process.env.ARGUS_ALLOWED_TARGETS = "other.example"
      const stillAllowed = runRegistryInvocation(spec(), { target }, resolved.binding)
      expect(stillAllowed.success).toBe(true)
      const refused = runRegistryInvocation(spec(), { target: "https://other.example" }, resolved.binding)
      expect(refused.success).toBe(false)
      expect(refused.error).toContain("outside the engagement scope")
    } finally {
      for (const key of envKeys) {
        const value = previous[key]
        if (value === undefined) delete process.env[key]
        else process.env[key] = value
      }
      resetSessionBindingCache()
      resetRunEngagement()
      rmSync(scratch, { recursive: true, force: true })
    }
  })
})
