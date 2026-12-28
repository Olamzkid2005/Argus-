import { describe, expect, test } from "bun:test"
import {
  analyzeShellCommand,
  checkFetchEgress,
  checkShellEgress,
  type DestinationChecker,
} from "../../../../src/argus/security/shell-egress"

const allowTarget = (allowed: string[]): DestinationChecker => (destination) => {
  const host = destination
    .replace(/^[a-z][a-z0-9+.-]*:\/\//i, "")
    .split(/[/?#]/)[0]
    .replace(/^.*@/, "")
    .split(":")[0]
    .toLowerCase()
  const matches = (pattern: string) => {
    const value = pattern.toLowerCase()
    if (value.startsWith("*.")) return host.endsWith(value.slice(1))
    return host === value
  }
  if (allowed.some(matches)) return { ok: true }
  return { ok: false, reason: `network access refused: destination ${destination} is outside the engagement scope` }
}

describe("shell egress gate", () => {
  test("unauthorized curl request is blocked", () => {
    const decision = checkShellEgress('curl -s https://other.ctfbox.net/api/v1/accounts -o /tmp/a.json', {
      checkDestination: allowTarget(["lab1.ctfbox.net"]),
    })
    expect(decision.allowed).toBe(false)
    expect(decision.reason).toContain("outside the engagement scope")
    expect(decision.destinations).toEqual(["https://other.ctfbox.net/api/v1/accounts"])
  })

  test("authorized curl request succeeds", () => {
    const decision = checkShellEgress('curl -s https://lab1.ctfbox.net/api/v1/me', {
      checkDestination: allowTarget(["*.ctfbox.net"]),
    })
    expect(decision.allowed).toBe(true)
    expect(decision.destinations).toEqual(["https://lab1.ctfbox.net/api/v1/me"])
  })

  test("unauthorized python network request is blocked", () => {
    const decision = checkShellEgress(
      `python3 -c "import urllib.request; urllib.request.urlopen('https://other.example/api')"`,
      { checkDestination: allowTarget(["lab1.ctfbox.net"]) },
    )
    expect(decision.allowed).toBe(false)
    expect(decision.tools).toContain("python3")
    expect(decision.destinations[0]).toContain("other.example")
  })

  test("quoted python code keeps its literal destination across semicolons", () => {
    const decision = checkShellEgress(
      `python3 -c "import urllib.request; urllib.request.urlopen('https://lab1.ctfbox.net/api')"`,
      { checkDestination: allowTarget(["lab1.ctfbox.net"]) },
    )
    expect(decision.allowed).toBe(true)
    expect(decision.destinations).toEqual(["https://lab1.ctfbox.net/api"])
  })

  test("python request with a runtime-built destination is refused", () => {
    const decision = checkShellEgress(
      `python3 -c "import os,urllib.request; urllib.request.urlopen('https://' + os.environ['H'])"`,
      { checkDestination: () => ({ ok: true }) },
    )
    expect(decision.allowed).toBe(false)
    expect(decision.reason).toContain("cannot be verified")
  })

  test("script file with an unauthorized curl destination is blocked", () => {
    const script = '#!/bin/zsh\ncurl -s "https://other.ctfbox.net$P" -H "Authorization: Bearer $TOK"\n'
    const decision = checkShellEgress("./api.sh GET /me", {
      checkDestination: allowTarget(["lab1.ctfbox.net"]),
      readFile: (path) => (path.endsWith("/api.sh") ? script : undefined),
      cwd: "/tmp/ctfbox",
    })
    expect(decision.allowed).toBe(false)
    expect(decision.destinations[0]).toContain("other.ctfbox.net")
  })

  test("script file with a computed host is refused", () => {
    const script = '#!/bin/sh\ncurl -s "https://$HOST/api"\n'
    const decision = checkShellEgress("./api.sh GET /me", {
      checkDestination: () => ({ ok: true }),
      readFile: (path) => (path.endsWith("/api.sh") ? script : undefined),
      cwd: "/tmp/ctfbox",
    })
    expect(decision.allowed).toBe(false)
    expect(decision.reason).toContain("cannot be verified")
  })

  test("nested bash -c network command is checked", () => {
    const decision = checkShellEgress(`bash -c "curl -s https://other.example/x"`, {
      checkDestination: allowTarget(["lab1.ctfbox.net"]),
    })
    expect(decision.allowed).toBe(false)
    expect(decision.destinations[0]).toContain("other.example")
  })

  test("local non-network commands continue to work", () => {
    for (const command of [
      "ls -la /tmp/ctfbox",
      "grep -n flag notes.txt",
      `python3 -c "print('hello')"`,
      "cat account.json | python3 -c \"import json,sys; print(list(json.load(sys.stdin).keys()))\"",
      "mkdir -p /tmp/ctfbox && echo done",
    ]) {
      const decision = checkShellEgress(command, { checkDestination: () => ({ ok: false, reason: "deny" }) })
      expect(decision.allowed, command).toBe(true)
    }
  })

  test("network tool with no verifiable destination is refused", () => {
    const decision = checkShellEgress("curl -s $URL/api", { checkDestination: () => ({ ok: true }) })
    expect(decision.allowed).toBe(false)
    expect(decision.reason).toContain("cannot be verified")
  })

  test("analysis reports the tools and destinations without a verdict", () => {
    const analysis = analyzeShellCommand('curl -X POST https://lab1.ctfbox.net/api/v1/accounts -d "{}"')
    expect(analysis.isNetwork).toBe(true)
    expect(analysis.tools).toContain("curl")
    expect(analysis.destinations).toEqual(["https://lab1.ctfbox.net/api/v1/accounts"])
  })
})

describe("webfetch egress gate", () => {
  test("unauthorized fetch is blocked", () => {
    const verdict = checkFetchEgress("https://other.example/page", { checkDestination: allowTarget(["lab1.ctfbox.net"]) })
    expect(verdict.ok).toBe(false)
  })

  test("authorized fetch succeeds", () => {
    const verdict = checkFetchEgress("https://lab1.ctfbox.net/page", { checkDestination: allowTarget(["lab1.ctfbox.net"]) })
    expect(verdict.ok).toBe(true)
  })
})
