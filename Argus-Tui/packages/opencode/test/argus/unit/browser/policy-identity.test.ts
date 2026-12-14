import { describe, expect, test } from "bun:test"
import { resolve } from "node:path"
import { policyIdentity } from "../../../../src/argus/browser/policy-identity"

// One shared golden file, produced by the Python implementation, is asserted
// from both languages. Pinning only hand-picked hostnames hid a real
// divergence: the WHATWG URL parser spells an IPv4-mapped address
// `::ffff:7f00:1` while Python's `ipaddress` spells it `::ffff:127.0.0.1`, so
// any policy that blocked or allowed one hashed differently on each side.
const GOLDEN_FILE = resolve(
  import.meta.dir,
  "../../../../../../../contracts/browser-egress-policy-identity.json",
)
const golden = (await Bun.file(GOLDEN_FILE).json()) as {
  cases: { in: [string, string, string[], string[], string]; digest: string }[]
}

// These digests were produced by the Python implementation in
// argus-workers/runtime/browser_egress.policy_identity. They pin the two
// languages to one canonical material set, not merely to each other.
const GOLDEN = "b154935021b4327fc32553c8f787662f0ab387bcc7323bfb2ea5e1191c59628f"
const GOLDEN_REORDERED = "81a715179efcb3d0304834bd30bdf3c52f38c2e20a52e445562f49f8cc00fa39"

describe("canonical V2 policy identity", () => {
  test("matches the Python implementation exactly", () => {
    expect(
      policyIdentity(
        "eng-1",
        "ALLOWLIST",
        ["Example.COM.:443", "https://API.Example.com.:8443/app.", "app.test:443"],
        ["Blocked.Test."],
        "2030-01-01T00:00:00Z",
      ),
    ).toBe(GOLDEN)
  })

  test("same rules in a different order, case or trailing dot are one version", () => {
    expect(
      policyIdentity(
        "eng-1",
        "allowlist",
        ["app.test:443", "example.com:443"],
        ["blocked.test"],
        "2030-01-01T00:00:00+00:00",
      ),
    ).toBe(GOLDEN_REORDERED)

    const base = policyIdentity("eng-1", "allowlist", ["a.test:443", "b.test:8443"], [], "")
    expect(
      policyIdentity("eng-1", "enforce", ["B.TEST.:8443", "a.test:443"], [""], ""),
    ).toBe(base)
  })

  test("reproduces every digest the Python supervisor computes", () => {
    expect(golden.cases.length).toBeGreaterThan(10)
    for (const entry of golden.cases) {
      const [engagement, mode, allowed, blocked, expires] = entry.in
      expect({ in: entry.in, digest: policyIdentity(engagement, mode, allowed, blocked, expires) }).toEqual(
        entry,
      )
    }
  })

  test("engagement, targets, blocked hosts, port and expiry all change the version", () => {
    const base = policyIdentity("eng-1", "allowlist", ["app.test:443"], ["bad.test"], "2030-01-01T00:00:00Z")
    for (const changed of [
      policyIdentity("eng-2", "allowlist", ["app.test:443"], ["bad.test"], "2030-01-01T00:00:00Z"),
      policyIdentity("eng-1", "allowlist", ["other.test:443"], ["bad.test"], "2030-01-01T00:00:00Z"),
      policyIdentity("eng-1", "allowlist", ["app.test:443"], ["other.test"], "2030-01-01T00:00:00Z"),
      policyIdentity("eng-1", "allowlist", ["app.test:8443"], ["bad.test"], "2030-01-01T00:00:00Z"),
      policyIdentity("eng-1", "allowlist", ["app.test:443"], ["bad.test"], "2031-01-01T00:00:00Z"),
    ]) {
      expect(changed).not.toBe(base)
    }
  })
})
