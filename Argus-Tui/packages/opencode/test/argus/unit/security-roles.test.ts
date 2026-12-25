/** Role tool policy: the verifier is deliberately narrower than vuln-scan. */

import { describe, expect, test } from "bun:test"
import { SECURITY_ROLES } from "../../../src/argus/agents/security-roles"

function allowList(role: string): string[] {
  const found = SECURITY_ROLES.find((r) => r.name === role)
  if (!found) throw new Error(`no such role: ${role}`)
  return Object.entries(found.permission)
    .filter(([, rule]) => rule === "allow")
    .map(([tool]) => tool)
}

describe("security role tool policy", () => {
  test("verifier excludes high-impact injectors and state-modifying tools", () => {
    const verifier = allowList("verifier")
    for (const excluded of [
      "sqlmap",
      "commix",
      "cloud-metadata-probe",
      "bucket-upload",
      "login",
      "register",
    ]) {
      expect(verifier, `verifier must not allow ${excluded}`).not.toContain(excluded)
    }
    // ...but keeps the core re-probing scanners and the finding verifier.
    for (const kept of ["nuclei", "dalfox", "nikto", "finding-verifier"]) {
      expect(verifier, `verifier must keep ${kept}`).toContain(kept)
    }
  })

  test("verifier is a strict subset of vuln-scan", () => {
    const scanner = new Set(allowList("vuln-scan"))
    for (const tool of allowList("verifier")) {
      if (tool === "bash" || tool === "read" || tool === "grep" || tool === "glob" || tool === "list") continue
      expect(scanner.has(tool), `verifier tool ${tool} not in vuln-scan`).toBe(true)
    }
    expect(allowList("verifier").length).toBeLessThan(allowList("vuln-scan").length)
  })

  test("bash follows the role policy, not a role name", () => {
    // The native OpenCode Bash tool is a built-in, not a YAML worker tool, so
    // it never appears in REGISTRY_TOOL_SPECS. Assert it directly in each
    // role's permission map: vuln-scan and verifier run commands; recon and
    // reporter must not.
    for (const role of ["vuln-scan", "verifier"]) {
      expect(allowList(role), `${role} must allow bash`).toContain("bash")
    }
    for (const role of ["recon", "reporter"]) {
      expect(allowList(role), `${role} must deny bash`).not.toContain("bash")
    }
  })

  test("attacker is unrestricted and reaches every high-risk and destructive tool", () => {
    const attacker = SECURITY_ROLES.find((r) => r.name === "attacker")
    expect(attacker).toBeDefined()
    expect(attacker?.mode).toBe("all")
    // The wildcard is an explicit allow, so no builtin (bash, edit, read,
    // external_directory, ...) is left at the default ask/deny.
    expect(attacker?.permission["*"]).toBe("allow")
    const allowed = new Set(allowList("attacker"))
    for (const tool of [
      "sqlmap",
      "commix",
      "hydra",
      "llm-exploit-sample",
      "cloud-metadata-probe",
      "sn1per",
      "masscan",
      "injector",
      "sqli-polyglot",
      "llm-polyglot",
      "session-hijack",
      "playwright-bola",
      "playwright-privesc",
      "playwright-xss",
      "register",
      "login",
      "bucket-upload",
    ]) {
      expect(allowed.has(tool), `attacker must allow ${tool}`).toBe(true)
    }
  })

  test("attacker is a superset of vuln-scan's registry tools", () => {
    const attacker = new Set(allowList("attacker"))
    // Builtins and inline-only tools are covered by the attacker's `*` wildcard
    // rather than named explicitly, so restrict the check to registry tools.
    const nonRegistry = new Set([
      "argus-collaboration",
      "argus-intelligence",
      "bash",
      "read",
      "grep",
      "glob",
      "list",
      "webfetch",
      "websearch",
    ])
    for (const tool of allowList("vuln-scan")) {
      if (nonRegistry.has(tool)) continue
      expect(attacker.has(tool), `attacker must allow ${tool}`).toBe(true)
    }
  })

  test("verifier's bash grant is explicit", () => {
    const verifier = SECURITY_ROLES.find((r) => r.name === "verifier")
    expect(verifier?.permission.bash).toBe("allow")
    const reporter = SECURITY_ROLES.find((r) => r.name === "reporter")
    expect(reporter?.permission.bash).toBeUndefined()
    expect(reporter?.permission["*"]).toBe("deny")
  })
})
