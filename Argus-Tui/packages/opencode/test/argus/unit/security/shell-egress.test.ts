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

  test("a single ampersand separates commands so the backgrounded client is checked", () => {
    const decision = checkShellEgress("echo ok & curl -s https://other.ctfbox.net/data", {
      checkDestination: allowTarget(["lab1.ctfbox.net"]),
    })
    expect(decision.allowed).toBe(false)
    expect(decision.destinations).toContain("https://other.ctfbox.net/data")
  })

  test("wrapper commands cannot hide a network tool", () => {
    const commands = [
      "timeout 5 curl -s https://other.ctfbox.net/x",
      "sudo -E -u root curl -s https://other.ctfbox.net/x",
      "xargs -I {} curl -s https://other.ctfbox.net/x",
      "nice -n 5 curl -s https://other.ctfbox.net/x",
      "watch -n 1 curl -s https://other.ctfbox.net/x",
      `bash -c "timeout 5 curl -s https://other.ctfbox.net/x"`,
      `flock /tmp/egress.lock -c "curl -s https://other.ctfbox.net/x"`,
    ]
    for (const command of commands) {
      const decision = checkShellEgress(command, {
        checkDestination: allowTarget(["lab1.ctfbox.net"]),
      })
      expect(decision.allowed, command).toBe(false)
      expect(decision.destinations.join(" "), command).toContain("other.ctfbox.net")
    }
    const allowed = checkShellEgress("timeout 5 curl -s https://lab1.ctfbox.net/x", {
      checkDestination: allowTarget(["lab1.ctfbox.net"]),
    })
    expect(allowed.allowed).toBe(true)
  })

  test("grouping, negation and eval do not hide a network tool", () => {
    const commands = [
      "(curl -s https://other.ctfbox.net/x)",
      "{ curl -s https://other.ctfbox.net/x; }",
      "! curl -s https://other.ctfbox.net/x",
      `eval "curl -s https://other.ctfbox.net/x"`,
      `bash -xc "curl -s https://other.ctfbox.net/x"`,
      `zsh -lc "curl -s https://other.ctfbox.net/x"`,
      `if curl -s https://other.ctfbox.net/x; then echo done; fi`,
    ]
    for (const command of commands) {
      const decision = checkShellEgress(command, {
        checkDestination: allowTarget(["lab1.ctfbox.net"]),
      })
      expect(decision.allowed, command).toBe(false)
      expect(decision.destinations.join(" "), command).toContain("other.ctfbox.net")
    }
  })

  test("an unreadable interpreter script is refused even without a URL", () => {
    const decision = checkShellEgress("python3 ./generated.py", {
      checkDestination: () => ({ ok: true }),
      readFile: () => undefined,
      cwd: "/tmp/ctfbox",
    })
    expect(decision.allowed).toBe(false)
    expect(decision.reason).toContain("cannot be verified")
    expect(decision.tools).toContain("python3")
  })

  test("python heredoc network use is checked from the body", () => {
    const literal = `python3 - <<'PY'\nimport requests\nrequests.get("https://other.ctfbox.net/x")\nPY`
    const denied = checkShellEgress(literal, {
      checkDestination: allowTarget(["lab1.ctfbox.net"]),
    })
    expect(denied.allowed).toBe(false)
    expect(denied.destinations).toContain("https://other.ctfbox.net/x")

    const dynamic = `python3 - <<'PY'\nimport socket\nsocket.create_connection((host, 443))\nPY`
    const refused = checkShellEgress(dynamic, { checkDestination: () => ({ ok: true }) })
    expect(refused.allowed).toBe(false)
    expect(refused.reason).toContain("cannot be verified")

    const local = `python3 - <<'PY'\nprint("hello")\nPY`
    const allowed = checkShellEgress(local, {
      checkDestination: () => ({ ok: false, reason: "deny" }),
    })
    expect(allowed.allowed).toBe(true)
  })

  test("source code piped to an interpreter is checked", () => {
    const literal = `echo "import requests; requests.get('https://other.ctfbox.net/x')" | python3 -`
    const denied = checkShellEgress(literal, {
      checkDestination: allowTarget(["lab1.ctfbox.net"]),
    })
    expect(denied.allowed).toBe(false)
    expect(denied.destinations).toContain("https://other.ctfbox.net/x")

    const dynamic = `echo "import socket; socket.create_connection((h, 80))" | python3 -`
    const refused = checkShellEgress(dynamic, { checkDestination: () => ({ ok: true }) })
    expect(refused.allowed).toBe(false)
    expect(refused.reason).toContain("cannot be verified")

    const local = `printf '1+1' | python3 -`
    const allowed = checkShellEgress(local, { checkDestination: () => ({ ok: false, reason: "deny" }) })
    expect(allowed.allowed).toBe(true)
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
