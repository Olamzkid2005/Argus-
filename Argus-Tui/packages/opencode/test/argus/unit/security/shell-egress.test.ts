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

  test("local python heredoc using local database files and filenames is allowed", () => {
    const denyAll: DestinationChecker = () => ({ ok: false, reason: "deny" })
    const migration = `python3 - <<'PY'
import os, psycopg2
url = os.environ.get("DATABASE_URL")
conn = psycopg2.connect(url)
cur = conn.cursor()
cur.execute("SELECT filename FROM _migrations")
files = ["runner.py", "manifest.json", "notes.txt"]
conn.close()
PY`
    const sqlite = `python3 - <<'PY'
import sqlite3
c = sqlite3.connect("assessments.db")
rows = c.execute("SELECT name FROM sqlite_master").fetchall()
print(rows)
PY`
    for (const command of [migration, sqlite]) {
      const decision = checkShellEgress(command, { checkDestination: denyAll })
      expect(decision.allowed, command).toBe(true)
      expect(decision.tools, command).toEqual([])
      expect(analyzeShellCommand(command).isNetwork, command).toBe(false)
    }
  })

  test("local python script with sqlite and json output filenames is allowed", () => {
    const script = [
      "import sqlite3, json, os",
      "con = sqlite3.connect(os.path.expanduser('~/.argus/assessments/assessments.db'))",
      "rows = con.execute('SELECT name FROM sqlite_master').fetchall()",
      "open('manifest.json', 'w').write(json.dumps(rows))",
      "open('runner.py', 'w').write('print(1)')",
    ].join("\n")
    const denyAll: DestinationChecker = () => ({ ok: false, reason: "deny" })
    const allowed = checkShellEgress("python3 ./export_session.py", {
      checkDestination: denyAll,
      readFile: () => script,
      cwd: "/tmp/argus",
    })
    expect(allowed.allowed).toBe(true)
    expect(allowed.tools).toEqual([])

    const heredoc = `python3 - <<'PY'\n${script}\nPY`
    expect(checkShellEgress(heredoc, { checkDestination: denyAll }).allowed).toBe(true)
  })

  test("remote database DSNs and socket imports are still gated", () => {
    const dsn = `python3 -c "import psycopg2; psycopg2.connect('postgresql://db.other.example/app')"`
    const denied = checkShellEgress(dsn, { checkDestination: allowTarget(["lab1.ctfbox.net"]) })
    expect(denied.allowed).toBe(false)
    expect(denied.destinations).toContain("postgresql://db.other.example/app")

    const sock = `python3 -c "from socket import socket\ns = socket()\ns.connect((h, 80))"`
    const unresolved = checkShellEgress(sock, { checkDestination: () => ({ ok: true }) })
    expect(unresolved.allowed).toBe(false)
    expect(unresolved.reason).toContain("cannot be verified")
  })

  test("a quoted local filename is not inferred as a host destination", () => {
    const decision = checkShellEgress(`curl -s https://lab1.ctfbox.net/api -o "out.json"`, {
      checkDestination: allowTarget(["lab1.ctfbox.net"]),
    })
    expect(decision.allowed).toBe(true)
    expect(decision.destinations).toEqual(["https://lab1.ctfbox.net/api"])
  })

  test("local git subcommands are not treated as network commands", () => {
    const denyAll: DestinationChecker = () => ({ ok: false, reason: "deny" })
    for (const command of [
      "git status",
      "git log --oneline -5",
      "git add -A",
      "git commit -m 'msg'",
      "git diff HEAD",
      "git branch -a",
      "git rev-parse HEAD",
      "git --version",
      "git -C . status",
      "git -c user.name=x commit -m y",
    ]) {
      const decision = checkShellEgress(command, { checkDestination: denyAll })
      expect(decision.allowed).toBe(true)
      expect(decision.tools).toEqual([])
      expect(analyzeShellCommand(command).isNetwork).toBe(false)
    }
  })

  test("network git subcommands are still scope checked", () => {
    const denied = checkShellEgress("git clone https://evil.example/x.git", {
      checkDestination: allowTarget(["lab1.ctfbox.net"]),
    })
    expect(denied.allowed).toBe(false)
    expect(denied.destinations).toContain("https://evil.example/x.git")

    const allowed = checkShellEgress("git clone https://lab1.ctfbox.net/x.git", {
      checkDestination: allowTarget(["*.ctfbox.net"]),
    })
    expect(allowed.allowed).toBe(true)

    // A global option value must not hide the subcommand.
    const hidden = checkShellEgress("git -C repo clone https://evil.example/x.git", {
      checkDestination: allowTarget(["lab1.ctfbox.net"]),
    })
    expect(hidden.allowed).toBe(false)
    expect(hidden.destinations).toContain("https://evil.example/x.git")
  })

  test("local openssl subcommands are not treated as network commands", () => {
    const allowed = checkShellEgress("openssl rand -hex 16", {
      checkDestination: () => ({ ok: false, reason: "deny" }),
    })
    expect(allowed.allowed).toBe(true)

    const denied = checkShellEgress("openssl s_client -connect evil.example:443", {
      checkDestination: allowTarget(["lab1.ctfbox.net"]),
    })
    expect(denied.allowed).toBe(false)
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
