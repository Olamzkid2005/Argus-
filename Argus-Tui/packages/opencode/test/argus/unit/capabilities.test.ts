/**
 * Milestone 3 — capability discovery and role-specific tool access.
 *
 * The runtime catalogue is derived from the live tool registry, the agent role
 * plus derived session permissions, installation/availability probes and the
 * shared tool circuit breaker. It never executes anything and an unknown tool
 * is always reported as `not_registered`, never invented.
 */
import { describe, expect, test } from "bun:test"
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "fs"
import { tmpdir } from "os"
import { join } from "path"
import { Effect, Exit, Layer } from "effect"
import type { PermissionV1 } from "@opencode-ai/core/v1/permission"
import { Agent } from "@/agent/agent"
import { Permission } from "@/permission"
import { ArgusCapabilitiesTool } from "@/tool/argus-capabilities"
import {
  checkNativeTemporarilyUnavailable,
  nativeToolHealth,
  runRegistryInvocation,
} from "@/tool/argus-tools"
import * as Tool from "@/tool/tool"
import { Truncate } from "@/tool/truncate"
import { REGISTRY_GENERATED_TOOLS } from "@/tool/argus-tools.generated"
import { REGISTRY_TOOL_SPECS } from "@/tool/argus-tools.specs.generated"
import { SECURITY_ROLES } from "@/argus/agents/security-roles"
import {
  BUILTIN_TOOL_IDS,
  buildCapabilityCatalogue,
  capabilityForTool,
  filterCapabilities,
  renderCapabilityContext,
  suggestRegisteredTools,
  type CapabilityCatalogueInput,
} from "@/argus/capabilities/catalog"
import type { RegistryToolSpec } from "@/tool/argus-tools"
import { resolveTools } from "@/session/llm/request"
import { testEffect } from "../../lib/effect"

const ALL_REGISTERED = [
  ...new Set([...REGISTRY_TOOL_SPECS.map((spec) => spec.id), ...BUILTIN_TOOL_IDS]),
]
const NMAP = REGISTRY_TOOL_SPECS.find((spec) => spec.id === "nmap")!

const it = testEffect(Layer.mergeAll(Truncate.defaultLayer, Agent.defaultLayer))

function roleRules(role: string, extra: PermissionV1.Ruleset = []): PermissionV1.Ruleset {
  const found = SECURITY_ROLES.find((item) => item.name === role)
  if (!found) throw new Error(`no such role: ${role}`)
  return Permission.merge(Permission.fromConfig(found.permission as any), extra)
}

function cleanCatalogue(role: string, overrides: Partial<CapabilityCatalogueInput> = {}) {
  return buildCapabilityCatalogue({
    role,
    rules: roleRules(role),
    registeredTools: ALL_REGISTERED,
    registrySpecs: REGISTRY_TOOL_SPECS,
    availabilityReason: () => null,
    installationReason: () => null,
    health: () => null,
    ...overrides,
  })
}

function entry(catalogue: ReturnType<typeof buildCapabilityCatalogue>, tool: string) {
  const found = catalogue.tools.find((item) => item.tool === tool)
  if (!found) throw new Error(`tool ${tool} is not in the catalogue`)
  return found
}

describe("runtime capability catalogue", () => {
  test("derives every registered tool from the live registry, not a hand list", () => {
    const catalogue = cleanCatalogue("recon")
    expect(catalogue.source).toBe("runtime")
    expect(catalogue.authorization.grants_execution).toBe(false)
    expect(catalogue.tools.length).toBe(ALL_REGISTERED.length)
    const ids = new Set(catalogue.tools.map((item) => item.tool))
    expect(ids.size).toBe(ALL_REGISTERED.length)
    for (const spec of REGISTRY_TOOL_SPECS) {
      const found = entry(catalogue, spec.id)
      expect(found.registered).toBe(true)
      expect(found.source).toBe("registry")
      expect(found.phases).toEqual([...spec.phases])
      expect(found.risk).toBe(spec.risk)
      expect(found.command_only).toBe(spec.commandOnly === true)
      expect(found.required_env).toEqual([...spec.requiredEnv])
    }
    const capabilities = entry(catalogue, "argus-capabilities")
    expect(capabilities.source).toBe("builtin")
    const read = entry(catalogue, "read")
    expect(read.source).toBe("builtin")
    expect(catalogue.summary.total_registered).toBe(ALL_REGISTERED.length)
    for (const item of catalogue.tools) {
      expect(item.executable).toBe(item.state === "executable")
      if (item.executable) {
        expect(item.registered).toBe(true)
        expect(item.enabled).toBe(true)
        expect(item.installed).toBe(true)
        expect(item.available).toBe(true)
        expect(item.permitted).toBe(true)
        expect(item.permission).toBe("allow")
        expect(item.temporarily_unavailable).toBe(false)
      }
    }
  })

  test("role permissions change executable tools, approvals and denials", () => {
    const recon = cleanCatalogue("recon")
    expect(entry(recon, "nmap").state).toBe("executable")
    expect(entry(recon, "nmap").permission).toBe("allow")
    expect(entry(recon, "argus-capabilities").state).toBe("executable")
    expect(entry(recon, "bash").state).toBe("denied")
    expect(entry(recon, "bash").permitted).toBe(false)
    expect(entry(recon, "bash").permission_reason).toContain("resolves to deny")
    expect(entry(recon, "sqlmap").state).toBe("denied")
    expect(entry(recon, "edit").state).toBe("denied")

    const scanner = cleanCatalogue("vuln-scan")
    expect(entry(scanner, "nmap").state).toBe("executable")
    expect(entry(scanner, "bash").state).toBe("executable")
    expect(entry(scanner, "semgrep").state).toBe("executable")
    expect(entry(scanner, "edit").state).toBe("denied")

    const attacker = cleanCatalogue("attacker")
    expect(entry(attacker, "sqlmap").state).toBe("executable")
    expect(entry(attacker, "bash").state).toBe("executable")
    expect(entry(attacker, "task").state).toBe("executable")
    expect(entry(attacker, "argus-capabilities").state).toBe("executable")
    expect(attacker.summary.counts.executable).toBe(ALL_REGISTERED.length)
    expect(attacker.summary.counts.denied).toBe(0)

    const reporter = cleanCatalogue("reporter")
    expect(entry(reporter, "executive-report-generator").state).toBe("executable")
    expect(entry(reporter, "coverage-report").state).toBe("executable")
    expect(entry(reporter, "nmap").state).toBe("denied")
    const edit = entry(reporter, "edit")
    expect(edit.state).toBe("restricted")
    expect(edit.permission).toBe("deny")
    expect(edit.permission_key).toBe("edit")
    expect(edit.pattern_scoped).toBe(true)
    expect(edit.permitted).toBe(true)
    expect(edit.executable).toBe(false)
    expect(edit.allowed_patterns).toEqual(["**/evidence/**", "**/reports/**"])
    // Edit-family tools share the edit permission.
    expect(entry(reporter, "write").state).toBe("restricted")
    expect(entry(reporter, "apply_patch").state).toBe("restricted")

    const refactor = cleanCatalogue("code-refactor")
    expect(entry(refactor, "edit").state).toBe("executable")
    expect(entry(refactor, "bash").state).toBe("executable")
    expect(entry(refactor, "semgrep").state).toBe("executable")
    expect(entry(refactor, "gitleaks").state).toBe("executable")
    expect(entry(refactor, "sqlmap").state).toBe("denied")
    expect(entry(refactor, "argus-capabilities").state).toBe("executable")
  })

  test("reports independent dimensions: enabled, installed, available, permission, temporary, pattern", () => {
    const baseRules = Permission.fromConfig({
      "*": "deny",
      nmap: "allow",
      read: "allow",
    } as any)
    let missing = "Tool nmap is unavailable: binary nmap is not installed on PATH."
    let unavailable: string | null = null
    let temporary: string | null = null
    const build = (overrides: Partial<CapabilityCatalogueInput> = {}) =>
      buildCapabilityCatalogue({
        role: "custom-role",
        rules: baseRules,
        registeredTools: ["nmap", "bash", "read", "mcp_search", "plugin_tool"],
        mcpTools: ["mcp_search"],
        registrySpecs: REGISTRY_TOOL_SPECS,
        installationReason: () => missing,
        availabilityReason: () => unavailable,
        health: () => temporary,
        ...overrides,
      })

    const first = build()
    expect(entry(first, "nmap").installed).toBe(false)
    expect(entry(first, "nmap").available).toBe(false)
    expect(entry(first, "nmap").state).toBe("unavailable")
    expect(entry(first, "nmap").reason).toContain("not installed")
    expect(entry(first, "bash").state).toBe("denied")
    expect(entry(first, "bash").permission_reason).toContain("resolves to deny")
    expect(entry(first, "read").state).toBe("executable")
    expect(entry(first, "mcp_search").source).toBe("mcp")
    expect(entry(first, "mcp_search").state).toBe("denied")
    expect(entry(first, "plugin_tool").source).toBe("custom")

    // Installed, but missing a required env credential: not available.
    missing = ""
    unavailable = "Tool nmap requires the NMAP_API_KEY environment variable, which is not set (missing credentials)."
    const missingCredential = build()
    expect(entry(missingCredential, "nmap").installed).toBe(true)
    expect(entry(missingCredential, "nmap").available).toBe(false)
    expect(entry(missingCredential, "nmap").state).toBe("unavailable")
    expect(entry(missingCredential, "nmap").availability_reason).toContain("NMAP_API_KEY")

    // Open circuit: temporarily unavailable even though installed and permitted.
    unavailable = null
    temporary = "Tool nmap is temporarily unavailable: circuit open after 8 consecutive failures."
    const opened = build()
    expect(entry(opened, "nmap").temporarily_unavailable).toBe(true)
    expect(entry(opened, "nmap").state).toBe("temporarily_unavailable")
    expect(entry(opened, "nmap").available).toBe(false)
    expect(entry(opened, "nmap").executable).toBe(false)
    expect(entry(opened, "nmap").reason).toContain("circuit open")

    // Disabled for this runtime: permission still allow, but not executable.
    temporary = null
    const disabled = build({ enabledTools: ["bash", "read", "mcp_search", "plugin_tool"] })
    expect(entry(disabled, "nmap").enabled).toBe(false)
    expect(entry(disabled, "nmap").permitted).toBe(true)
    expect(entry(disabled, "nmap").state).toBe("disabled")
    expect(entry(disabled, "nmap").executable).toBe(false)
    expect(entry(disabled, "nmap").enabled_reason).toContain("Not enabled")

    // Command-only tools carry a specific disabled reason.
    const commandOnly = REGISTRY_TOOL_SPECS.find((spec) => spec.commandOnly)!
    const commandCatalogue = buildCapabilityCatalogue({
      role: "custom-role",
      rules: Permission.fromConfig({ "*": "deny", [commandOnly.id]: "allow" } as any),
      registeredTools: [commandOnly.id],
      enabledTools: [],
      registrySpecs: REGISTRY_TOOL_SPECS,
      availabilityReason: () => null,
      installationReason: () => null,
      health: () => null,
    })
    expect(entry(commandCatalogue, commandOnly.id).state).toBe("disabled")
    expect(entry(commandCatalogue, commandOnly.id).enabled_reason).toContain("Command-only")

    // Ask: requires approval and is not executable without approval.
    const asked = build({
      rules: Permission.fromConfig({ "*": "deny", nmap: "ask" } as any),
      enabledTools: ["nmap"],
    })
    expect(entry(asked, "nmap").state).toBe("requires_approval")
    expect(entry(asked, "nmap").permission).toBe("ask")
    expect(entry(asked, "nmap").requires_approval).toBe(true)
    expect(entry(asked, "nmap").permitted).toBe(false)
    expect(entry(asked, "nmap").executable).toBe(false)
    expect(entry(asked, "nmap").permission_reason).toContain("Approval required")

    // Pattern-scoped permission and pattern-level approval.
    const restrictedRules = Permission.fromConfig({
      "*": "deny",
      bash: { "*": "deny", "git *": "allow" },
    } as any)
    const restricted = buildCapabilityCatalogue({
      role: "custom-role",
      rules: restrictedRules,
      registeredTools: ["bash", "edit"],
      registrySpecs: REGISTRY_TOOL_SPECS,
      availabilityReason: () => null,
      installationReason: () => null,
      health: () => null,
    })
    expect(entry(restricted, "bash").state).toBe("restricted")
    expect(entry(restricted, "bash").permitted).toBe(true)
    expect(entry(restricted, "bash").pattern_scoped).toBe(true)
    expect(entry(restricted, "bash").allowed_patterns).toEqual(["git *"])
    expect(entry(restricted, "bash").executable).toBe(false)

    const approvalRules = Permission.fromConfig({
      "*": "deny",
      bash: { "*": "allow", "git push *": "ask" },
    } as any)
    const approval = buildCapabilityCatalogue({
      role: "custom-role",
      rules: approvalRules,
      registeredTools: ["bash", "edit"],
      registrySpecs: REGISTRY_TOOL_SPECS,
      availabilityReason: () => null,
      installationReason: () => null,
      health: () => null,
    })
    expect(entry(approval, "bash").state).toBe("executable")
    expect(entry(approval, "bash").requires_approval).toBe(false)
    expect(entry(approval, "bash").approval_patterns).toEqual(["git push *"])
  })

  test("overlapping pattern rules are reported as an ordered chain, not one representative command", () => {
    const restrictedRules = Permission.fromConfig({
      "*": "deny",
      bash: { "*": "deny", "git *": "allow", "git push *": "deny" },
    } as any)
    const restricted = buildCapabilityCatalogue({
      role: "custom-role",
      rules: restrictedRules,
      registeredTools: ["bash"],
      registrySpecs: REGISTRY_TOOL_SPECS,
      availabilityReason: () => null,
      installationReason: () => null,
      health: () => null,
    })
    const bash = entry(restricted, "bash")
    expect(bash.state).toBe("restricted")
    expect(bash.patterns).toEqual([
      { pattern: "*", action: "deny" },
      { pattern: "git *", action: "allow" },
      { pattern: "git push *", action: "deny" },
    ])
    // The allow pattern is listed, but the ordered chain and reason keep the
    // later narrower deny visible instead of presenting `git *` as fully allowed.
    expect(bash.allowed_patterns).toEqual(["git *"])
    expect(bash.candidate_allowed_patterns).toEqual(["git *"])
    expect(bash.permission_reason).toContain("git *")
    expect(bash.permission_reason).toContain("git push *=deny")
    expect(bash.permission_reason).toContain("last matching rule wins")
    expect(renderCapabilityContext(restricted)).toContain("git push *=deny")

    const askRules = Permission.fromConfig({
      "*": "deny",
      bash: { "*": "allow", "git *": "ask", "git push *": "allow" },
    } as any)
    const asked = buildCapabilityCatalogue({
      role: "custom-role",
      rules: askRules,
      registeredTools: ["bash"],
      registrySpecs: REGISTRY_TOOL_SPECS,
      availabilityReason: () => null,
      installationReason: () => null,
      health: () => null,
    })
    const askBash = entry(asked, "bash")
    expect(askBash.patterns).toEqual([
      { pattern: "*", action: "allow" },
      { pattern: "git *", action: "ask" },
      { pattern: "git push *", action: "allow" },
    ])
    expect(askBash.approval_patterns).toEqual(["git *"])
    expect(askBash.permission_reason).toContain("git *=ask")
    expect(askBash.permission_reason).toContain("git push *=allow")
    expect(askBash.permission_reason).toContain("last matching rule wins")
  })

  test("an allow pattern wholly shadowed by a later broader denial is a candidate, not permitted", () => {
    const rules = Permission.fromConfig({
      "*": "deny",
      bash: { "git *": "allow", "*": "deny" },
    } as any)
    const catalogue = buildCapabilityCatalogue({
      role: "custom-role",
      rules,
      registeredTools: ["bash"],
      registrySpecs: REGISTRY_TOOL_SPECS,
      availabilityReason: () => null,
      installationReason: () => null,
      health: () => null,
    })
    const bash = entry(catalogue, "bash")
    expect(bash.patterns).toEqual([
      { pattern: "git *", action: "allow" },
      { pattern: "*", action: "deny" },
    ])
    // `git *` is still visible as a candidate allow rule, but the later `*`
    // denial matches every command, so no input is genuinely permitted.
    expect(bash.candidate_allowed_patterns).toEqual(["git *"])
    expect(bash.allowed_patterns).toEqual([])
    expect(bash.pattern_scoped).toBe(false)
    expect(bash.permitted).toBe(false)
    expect(bash.executable).toBe(false)
    expect(bash.state).toBe("denied")
    expect(bash.permission_reason).toContain("shadowed")
    expect(bash.permission_reason).toContain("git *")
    expect(bash.permission_reason).toContain("last matching rule wins")

    // The same distinction applies to an ask pattern shadowed by a later allow.
    const askRules = Permission.fromConfig({
      "*": "allow",
      bash: { "git *": "ask", "*": "allow" },
    } as any)
    const asked = buildCapabilityCatalogue({
      role: "custom-role",
      rules: askRules,
      registeredTools: ["bash"],
      registrySpecs: REGISTRY_TOOL_SPECS,
      availabilityReason: () => null,
      installationReason: () => null,
      health: () => null,
    })
    const askBash = entry(asked, "bash")
    expect(askBash.patterns).toEqual([
      { pattern: "git *", action: "ask" },
      { pattern: "*", action: "allow" },
    ])
    expect(askBash.candidate_approval_patterns).toEqual(["git *"])
    expect(askBash.approval_patterns).toEqual([])
    expect(askBash.permitted).toBe(true)
    expect(askBash.state).toBe("executable")
  })

  test("an allow pattern covered only by the union of later denials is a candidate, not permitted", () => {
    const rules = Permission.fromConfig({
      "*": "deny",
      bash: { "foo*": "allow", "foo": "deny", "foo?*": "deny" },
    } as any)
    const catalogue = buildCapabilityCatalogue({
      role: "custom-role",
      rules,
      registeredTools: ["bash"],
      registrySpecs: REGISTRY_TOOL_SPECS,
      availabilityReason: () => null,
      installationReason: () => null,
      health: () => null,
    })
    const bash = entry(catalogue, "bash")
    expect(bash.patterns).toEqual([
      { pattern: "*", action: "deny" },
      { pattern: "foo*", action: "allow" },
      { pattern: "foo", action: "deny" },
      { pattern: "foo?*", action: "deny" },
    ])
    // No single later denial covers `foo*`: `foo` denies the exact input and
    // `foo?*` denies every longer input. Their union plus the global `*` denial
    // leaves no input that `foo*` actually permits.
    expect(bash.candidate_allowed_patterns).toEqual(["foo*"])
    expect(bash.allowed_patterns).toEqual([])
    expect(bash.pattern_scoped).toBe(false)
    expect(bash.permitted).toBe(false)
    expect(bash.executable).toBe(false)
    expect(bash.state).toBe("denied")
    expect(bash.permission_reason).toContain("shadowed")
    expect(bash.permission_reason).toContain("foo*")

    // A gap left by the union keeps the allow pattern reachable.
    const gapRules = Permission.fromConfig({
      "*": "deny",
      bash: { "foo*": "allow", "foo": "deny", "foo??": "deny" },
    } as any)
    const gapCatalogue = buildCapabilityCatalogue({
      role: "custom-role",
      rules: gapRules,
      registeredTools: ["bash"],
      registrySpecs: REGISTRY_TOOL_SPECS,
      availabilityReason: () => null,
      installationReason: () => null,
      health: () => null,
    })
    const gapBash = entry(gapCatalogue, "bash")
    expect(gapBash.candidate_allowed_patterns).toEqual(["foo*"])
    expect(gapBash.allowed_patterns).toEqual(["foo*"])
    expect(gapBash.permitted).toBe(true)
    expect(gapBash.state).toBe("restricted")

    // The same union rule applies to an ask pattern collectively covered by
    // later allow rules.
    const askRules = Permission.fromConfig({
      "*": "deny",
      bash: { "*": "allow", "foo*": "ask", "foo": "allow", "foo?*": "allow" },
    } as any)
    const asked = buildCapabilityCatalogue({
      role: "custom-role",
      rules: askRules,
      registeredTools: ["bash"],
      registrySpecs: REGISTRY_TOOL_SPECS,
      availabilityReason: () => null,
      installationReason: () => null,
      health: () => null,
    })
    const askBash = entry(asked, "bash")
    expect(askBash.patterns).toEqual([
      { pattern: "*", action: "allow" },
      { pattern: "foo*", action: "ask" },
      { pattern: "foo", action: "allow" },
      { pattern: "foo?*", action: "allow" },
    ])
    expect(askBash.candidate_approval_patterns).toEqual(["foo*"])
    expect(askBash.approval_patterns).toEqual([])
    expect(askBash.permitted).toBe(true)
    expect(askBash.state).toBe("executable")
  })

  test("shadow reachability uses the same slash normalization and Windows case folding as Wildcard.match", () => {
    const build = (permission: Record<string, unknown>, platform?: NodeJS.Platform) =>
      buildCapabilityCatalogue({
        role: "custom-role",
        rules: Permission.fromConfig({ "*": "deny", ...permission } as any),
        registeredTools: ["edit"],
        registrySpecs: REGISTRY_TOOL_SPECS,
        availabilityReason: () => null,
        installationReason: () => null,
        health: () => null,
        platform,
      })

    // Backslash and forward slash patterns describe the same path language to
    // Wildcard.match on every platform, so the later deny shadows the allow.
    const backslashAllow = entry(
      build({ edit: { "workspace\\*": "allow", "workspace/*": "deny" } }, "linux"),
      "edit",
    )
    expect(backslashAllow.patterns).toEqual([
      { pattern: "*", action: "deny" },
      { pattern: "workspace\\*", action: "allow" },
      { pattern: "workspace/*", action: "deny" },
    ])
    expect(backslashAllow.candidate_allowed_patterns).toEqual(["workspace\\*"])
    expect(backslashAllow.allowed_patterns).toEqual([])
    expect(backslashAllow.pattern_scoped).toBe(false)
    expect(backslashAllow.permitted).toBe(false)
    expect(backslashAllow.state).toBe("denied")
    expect(backslashAllow.permission_reason).toContain("shadowed")

    // The same applies when the candidate uses a forward slash and the later
    // denial uses a backslash.
    const slashAllow = entry(
      build({ edit: { "workspace/*": "allow", "workspace\\*": "deny" } }, "linux"),
      "edit",
    )
    expect(slashAllow.candidate_allowed_patterns).toEqual(["workspace/*"])
    expect(slashAllow.allowed_patterns).toEqual([])
    expect(slashAllow.permitted).toBe(false)
    expect(slashAllow.state).toBe("denied")

    // On Windows the real matcher is case-insensitive, so a case-differing
    // later denial covers the allow; on other platforms it does not.
    const caseRules = { edit: { "Workspace/*": "allow", "workspace/*": "deny" } }
    const windows = entry(build(caseRules, "win32"), "edit")
    expect(windows.candidate_allowed_patterns).toEqual(["Workspace/*"])
    expect(windows.allowed_patterns).toEqual([])
    expect(windows.permitted).toBe(false)
    expect(windows.state).toBe("denied")

    const linux = entry(build(caseRules, "linux"), "edit")
    expect(linux.candidate_allowed_patterns).toEqual(["Workspace/*"])
    expect(linux.allowed_patterns).toEqual(["Workspace/*"])
    expect(linux.permitted).toBe(true)
    expect(linux.state).toBe("restricted")

    // Case-insensitive `?` patterns follow the same canonical form: a
    // case-differing `?` denial covers the allow, while `workspace/*` alone
    // leaves inputs such as `workxpace/...` reachable through the `?`.
    const windowsQuestion = entry(
      build({ edit: { "Work?pace/*": "allow", "work?pace/*": "deny" } }, "win32"),
      "edit",
    )
    expect(windowsQuestion.candidate_allowed_patterns).toEqual(["Work?pace/*"])
    expect(windowsQuestion.allowed_patterns).toEqual([])
    expect(windowsQuestion.permitted).toBe(false)
    expect(windowsQuestion.state).toBe("denied")

    const windowsQuestionGap = entry(
      build({ edit: { "Work?pace/*": "allow", "workspace/*": "deny" } }, "win32"),
      "edit",
    )
    expect(windowsQuestionGap.candidate_allowed_patterns).toEqual(["Work?pace/*"])
    expect(windowsQuestionGap.allowed_patterns).toEqual(["Work?pace/*"])
    expect(windowsQuestionGap.permitted).toBe(true)
    expect(windowsQuestionGap.state).toBe("restricted")
  })

  test("Windows case folding uses JavaScript regex /i equivalence, not toLowerCase()", () => {
    const build = (permission: Record<string, unknown>) =>
      buildCapabilityCatalogue({
        role: "custom-role",
        rules: Permission.fromConfig({ "*": "deny", ...permission } as any),
        registeredTools: ["edit"],
        registrySpecs: REGISTRY_TOOL_SPECS,
        availabilityReason: () => null,
        installationReason: () => null,
        health: () => null,
        platform: "win32",
      })

    // The real non-Unicode /i matcher treats `σ` and final sigma `ς` as the
    // same character (both canonicalize to `Σ`), so the later `ς*` denial
    // covers every input of the `σ*` allow. toLowerCase() keeps them distinct
    // and would wrongly report an allowed pattern.
    const sigma = entry(build({ edit: { "σ*": "allow", "ς*": "deny" } }), "edit")
    expect(sigma.patterns).toEqual([
      { pattern: "*", action: "deny" },
      { pattern: "σ*", action: "allow" },
      { pattern: "ς*", action: "deny" },
    ])
    expect(sigma.candidate_allowed_patterns).toEqual(["σ*"])
    expect(sigma.allowed_patterns).toEqual([])
    expect(sigma.pattern_scoped).toBe(false)
    expect(sigma.permitted).toBe(false)
    expect(sigma.state).toBe("denied")
    expect(sigma.permission_reason).toContain("shadowed")

    // The real non-Unicode /i matcher does not equate `k` with the Kelvin sign
    // `K` (`k` canonicalizes to `K`, `K` stays `K`), so `kabc` remains allowed
    // by `k*` and is not caught by the later `K*` denial. toLowerCase() maps
    // both to `k` and would wrongly report that no input is allowed.
    const kelvin = entry(build({ edit: { "k*": "allow", "K*": "deny" } }), "edit")
    expect(kelvin.patterns).toEqual([
      { pattern: "*", action: "deny" },
      { pattern: "k*", action: "allow" },
      { pattern: "K*", action: "deny" },
    ])
    expect(kelvin.candidate_allowed_patterns).toEqual(["k*"])
    expect(kelvin.allowed_patterns).toEqual(["k*"])
    expect(kelvin.pattern_scoped).toBe(true)
    expect(kelvin.permitted).toBe(true)
    expect(kelvin.state).toBe("restricted")
  })

  test("reflects dynamic changes on the next call: permissions, install, health", () => {
    let rules = Permission.fromConfig({ "*": "deny", nmap: "deny" } as any)
    let missing = "Tool nmap is unavailable: binary nmap is not installed on PATH."
    let temporary: string | null = null
    const build = () =>
      buildCapabilityCatalogue({
        role: "dynamic-role",
        rules,
        registeredTools: ["nmap"],
        registrySpecs: REGISTRY_TOOL_SPECS,
        installationReason: () => missing,
        availabilityReason: () => null,
        health: () => temporary,
      })

    expect(entry(build(), "nmap").state).toBe("denied")

    rules = Permission.fromConfig({ "*": "deny", nmap: "allow" } as any)
    expect(entry(build(), "nmap").state).toBe("unavailable")

    missing = ""
    temporary = "Tool nmap is temporarily unavailable: circuit open after 8 consecutive failures."
    expect(entry(build(), "nmap").state).toBe("temporarily_unavailable")

    temporary = null
    const ready = entry(build(), "nmap")
    expect(ready.state).toBe("executable")
    expect(ready.executable).toBe(true)
    expect(ready.installed).toBe(true)
    expect(ready.available).toBe(true)
    expect(ready.permitted).toBe(true)

    rules = Permission.fromConfig({ "*": "deny", nmap: "ask" } as any)
    expect(entry(build(), "nmap").state).toBe("requires_approval")
  })

  test("detects a real executable appearing on and disappearing from PATH", () => {
    const dir = mkdtempSync(join(tmpdir(), "argus-m3-cap-"))
    const command = `argus-m3-dynamic-probe-${process.pid}`
    const spec = {
      id: command,
      toolName: command,
      command,
      args: [],
      params: [],
      timeoutMs: 5000,
      requiredEnv: [],
      optionalEnv: [],
      dependencies: [],
      phases: ["scan"],
      risk: "low",
      findingsExitCodes: [],
      permissions: {},
      outputSchema: {},
      sideEffects: [],
      authRequirements: [],
      prerequisites: [],
      metadataEnforcement: {},
    } as unknown as RegistryToolSpec
    const oldPath = process.env.PATH
    const build = () =>
      buildCapabilityCatalogue({
        role: "custom-role",
        rules: Permission.fromConfig({ "*": "deny", [command]: "allow" } as any),
        registeredTools: [command],
        registrySpecs: [spec],
      })
    try {
      process.env.PATH = `${dir}:${oldPath ?? ""}`
      const missing = entry(build(), command)
      expect(missing.installed).toBe(false)
      expect(missing.state).toBe("unavailable")
      expect(missing.reason).toContain("not installed on PATH")

      const binary = join(dir, command)
      writeFileSync(binary, "#!/bin/sh\nexit 0\n", { mode: 0o755 })
      chmodSync(binary, 0o755)
      const appeared = entry(build(), command)
      expect(appeared.installed).toBe(true)
      expect(appeared.available).toBe(true)
      expect(appeared.state).toBe("executable")
      expect(appeared.executable).toBe(true)

      rmSync(binary)
      const disappeared = entry(build(), command)
      expect(disappeared.installed).toBe(false)
      expect(disappeared.state).toBe("unavailable")
      expect(disappeared.executable).toBe(false)
    } finally {
      process.env.PATH = oldPath
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("the shared native circuit breaker opens on repeated failures and recovers on success", () => {
    const id = "nmap"
    const build = () =>
      buildCapabilityCatalogue({
        role: "vuln-scan",
        rules: roleRules("vuln-scan"),
        registeredTools: [id],
        registrySpecs: REGISTRY_TOOL_SPECS,
        availabilityReason: () => null,
        installationReason: () => null,
      })
    try {
      for (let i = 0; i < 8; i++) nativeToolHealth.recordFailure(id, "simulated native failure", undefined, 1)
      expect(checkNativeTemporarilyUnavailable(id)).toContain("circuit open")
      const opened = entry(build(), id)
      expect(opened.state).toBe("temporarily_unavailable")
      expect(opened.temporarily_unavailable).toBe(true)
      expect(opened.available).toBe(false)
      expect(opened.executable).toBe(false)
      expect(opened.temporary_reason).toContain("circuit open")

      nativeToolHealth.recordSuccess(id, 1)
      expect(checkNativeTemporarilyUnavailable(id)).toBeNull()
      const recovered = entry(build(), id)
      expect(recovered.state).toBe("executable")
      expect(recovered.temporarily_unavailable).toBe(false)
      expect(recovered.executable).toBe(true)
    } finally {
      nativeToolHealth.recordSuccess(id, 1)
    }
  })

  test("catalogue health inspection never consumes the half-open probe before the real invocation", () => {
    const dir = mkdtempSync(join(tmpdir(), "argus-m3-probe-"))
    const id = `argus-m3-probe-${process.pid}`
    const binary = join(dir, id)
    writeFileSync(binary, "#!/bin/sh\necho probe-executed\n", { mode: 0o755 })
    chmodSync(binary, 0o755)
    const spec = {
      id,
      toolName: id,
      command: id,
      args: [],
      params: [],
      timeoutMs: 5000,
      requiredEnv: [],
      optionalEnv: [],
      dependencies: [],
      phases: ["scan"],
      risk: "low",
      findingsExitCodes: [],
    } as RegistryToolSpec
    const oldPath = process.env.PATH
    const oldScopeMode = process.env.ARGUS_SCOPE_MODE
    const oldAllowed = process.env.ARGUS_ALLOWED_TARGETS
    const oldBlocked = process.env.ARGUS_BLOCKED_TARGETS
    try {
      process.env.PATH = `${dir}:${oldPath ?? ""}`
      process.env.ARGUS_SCOPE_MODE = "allowlist"
      process.env.ARGUS_ALLOWED_TARGETS = "probe.example"
      delete process.env.ARGUS_BLOCKED_TARGETS
      for (let i = 0; i < 8; i++) nativeToolHealth.recordFailure(id, "simulated native failure", undefined, 1)
      const record = nativeToolHealth.getToolStatus(id)!
      expect(record.circuitOpen).toBe(true)
      expect(record.halfOpen).toBe(false)
      // Advance the wall-clock cooldown without waiting for the real timeout.
      record.circuitOpenedAt = Date.now() - 10_000_000

      const catalogue = buildCapabilityCatalogue({
        role: "probe-role",
        rules: Permission.fromConfig({ "*": "deny", [id]: "allow" } as any),
        registeredTools: [id],
        registrySpecs: [spec],
      })
      const probed = entry(catalogue, id)
      expect(probed.state).toBe("executable")
      expect(probed.temporarily_unavailable).toBe(false)
      // Building the catalogue only inspected health; the probe slot is free.
      expect(record.halfOpen).toBe(false)
      expect(nativeToolHealth.isHealthyReadOnly(id)).toBe(true)

      const result = runRegistryInvocation(
        spec,
        { target: "https://probe.example" },
        {
          engagementId: "ENG-probe-test",
          target: "https://probe.example",
          scope: {
            policy: "allowlist",
            source: "test_scope",
            authorized: true,
            domains: ["probe.example"],
            ipRanges: [],
            unscopedAllowed: false,
          },
        },
      )
      expect(result.error).toBe("")
      expect(result.success).toBe(true)
      expect(result.data).toContain("probe-executed")
      expect(nativeToolHealth.getToolStatus(id)!.circuitOpen).toBe(false)
    } finally {
      process.env.PATH = oldPath
      if (oldScopeMode === undefined) delete process.env.ARGUS_SCOPE_MODE
      else process.env.ARGUS_SCOPE_MODE = oldScopeMode
      if (oldAllowed === undefined) delete process.env.ARGUS_ALLOWED_TARGETS
      else process.env.ARGUS_ALLOWED_TARGETS = oldAllowed
      if (oldBlocked === undefined) delete process.env.ARGUS_BLOCKED_TARGETS
      else process.env.ARGUS_BLOCKED_TARGETS = oldBlocked
      nativeToolHealth.reset(id)
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("unknown tools are not_registered; suggestions only name registered tools", () => {
    const catalogue = cleanCatalogue("recon")
    const unknown = capabilityForTool(catalogue, "definitely-not-a-tool")
    expect(unknown.registered).toBe(false)
    expect(unknown.source).toBe("unknown")
    expect(unknown.state).toBe("not_registered")
    expect(unknown.executable).toBe(false)
    expect(unknown.available).toBe(false)
    expect(unknown.permitted).toBe(false)
    expect(unknown.permission).toBe("unknown")
    expect(unknown.reason).toContain("not in the registered tool catalogue")

    const suggestions = suggestRegisteredTools(catalogue, "nuc")
    expect(suggestions).toContain("nuclei")
    const registered = new Set(ALL_REGISTERED)
    for (const name of suggestRegisteredTools(catalogue, "zzzz-not-real")) {
      expect(registered.has(name)).toBe(true)
    }
    for (const name of suggestions) expect(registered.has(name)).toBe(true)
  })

  test("filters, caps limits and renders a grounded capability prompt block", () => {
    const catalogue = cleanCatalogue("recon")
    const denied = filterCapabilities(catalogue, "denied", 2)
    expect(denied.length).toBe(2)
    for (const item of denied) expect(item.state).toBe("denied")
    expect(filterCapabilities(catalogue, "all", 1).length).toBe(1)
    expect(filterCapabilities(catalogue, "no-such-state").length).toBe(0)

    const text = renderCapabilityContext(catalogue)
    expect(text).toContain('<capability_surface role="recon" source="runtime">')
    expect(text).toContain("Do not claim a tool, installation or permission that is not listed here")
    expect(text).toContain("Executable now")
    expect(text).toContain("nmap")
    expect(text).toContain("Permission denied")
    expect(text).toContain("bash")
    expect(text).toContain("argus-capabilities")
    expect(text).not.toContain("definitely-not-a-tool")
    expect(text.endsWith("</capability_surface>")).toBe(true)

    const short = renderCapabilityContext(catalogue, 300)
    expect(short.length).toBeLessThanOrEqual(300)
    expect(short).toContain("truncated")
    expect(short.endsWith("</capability_surface>")).toBe(true)
  })
})

describe("role-specific tool resolution", () => {
  const allTools = Object.fromEntries(ALL_REGISTERED.map((id) => [id, {} as any]))
  const agent = (role: string) => ({ name: role, permission: roleRules(role) }) as Agent.Info
  const visible = (role: string, sessionRules: PermissionV1.Ruleset = []) =>
    new Set(
      Object.keys(
        resolveTools({
          tools: allTools,
          agent: agent(role),
          permission: sessionRules,
          user: { tools: {} } as any,
        }),
      ),
    )

  test("recon sees read/recon/approval tools but not bash, edit or sqlmap", () => {
    const tools = visible("recon")
    for (const id of ["read", "glob", "grep", "nmap", "httpx", "argus-capabilities", "argus-collaboration"]) {
      expect(tools.has(id), `recon should see ${id}`).toBe(true)
    }
    for (const id of ["bash", "edit", "write", "apply_patch", "sqlmap", "task", "executive-report-generator"]) {
      expect(tools.has(id), `recon must not see ${id}`).toBe(false)
    }
  })

  test("reporter sees report engines and edit (pattern-scoped) but not scanners or bash", () => {
    const tools = visible("reporter")
    for (const id of ["coverage-report", "engagement-analytics-engine", "evidence-intelligence-engine", "executive-report-generator", "workflow-intelligence-engine", "edit", "argus-capabilities"]) {
      expect(tools.has(id), `reporter should see ${id}`).toBe(true)
    }
    for (const id of ["bash", "nmap", "semgrep", "sqlmap", "task"]) {
      expect(tools.has(id), `reporter must not see ${id}`).toBe(false)
    }
  })

  test("code-refactor sees edit/bash/static analysis but not offensive tools", () => {
    const tools = visible("code-refactor")
    for (const id of ["read", "edit", "write", "apply_patch", "bash", "semgrep", "gitleaks", "bandit", "trivy", "argus-capabilities"]) {
      expect(tools.has(id), `code-refactor should see ${id}`).toBe(true)
    }
    for (const id of ["sqlmap", "commix", "hydra", "cloud-metadata-probe", "task", "nuclei"]) {
      expect(tools.has(id), `code-refactor must not see ${id}`).toBe(false)
    }
  })

  test("attacker sees every registered tool including high-risk and edit tools", () => {
    const tools = visible("attacker")
    expect(tools.size).toBe(ALL_REGISTERED.length)
    for (const id of ["sqlmap", "cloud-metadata-probe", "bash", "edit", "task", "argus-capabilities"]) {
      expect(tools.has(id), `attacker should see ${id}`).toBe(true)
    }
  })

  test("session/parent restrictions remove tools even when the role allows them", () => {
    const restriction: PermissionV1.Ruleset = [{ permission: "nmap", pattern: "*", action: "deny" }]
    expect(visible("recon").has("nmap")).toBe(true)
    expect(visible("recon", restriction).has("nmap")).toBe(false)
    const refactorRestriction: PermissionV1.Ruleset = [{ permission: "bash", pattern: "*", action: "deny" }]
    expect(visible("code-refactor").has("bash")).toBe(true)
    expect(visible("code-refactor", refactorRestriction).has("bash")).toBe(false)
  })
})

describe("runtime capability tool and generated permission enforcement", () => {
  function makeCtx(agentName: string, extra: Record<string, unknown>, asks: any[]): Tool.Context {
    return {
      sessionID: "ses_test",
      messageID: "msg_test",
      agent: agentName,
      abort: new AbortController().signal,
      callID: "call_test",
      extra,
      messages: [],
      metadata: () => Effect.void,
      ask: (req: any) => {
        asks.push(req)
        return Effect.void
      },
    } as unknown as Tool.Context
  }

  it.instance("argus-capabilities returns runtime summary/list/inspect and never grants execution", () =>
    Effect.gen(function* () {
      const info = yield* ArgusCapabilitiesTool
      const def = yield* Tool.init(info)
      const asks: any[] = []
      const run = (agentName: string, params: Record<string, unknown>, extra: Record<string, unknown>) =>
        def.execute(params as any, makeCtx(agentName, extra, asks))

      const reconExtra = {
        toolIDs: ALL_REGISTERED,
        enabledToolIDs: ALL_REGISTERED,
        mcpToolIDs: [],
        effectivePermission: roleRules("recon"),
      }
      const summary = JSON.parse((yield* run("recon", { action: "summary" }, reconExtra)).output)
      expect(asks[0]?.permission).toBe("argus-capabilities")
      expect(summary.success).toBe(true)
      expect(summary.role).toBe("recon")
      expect(summary.source).toBe("runtime")
      expect(summary.authorization).toEqual({ grants_execution: false })
      expect(summary.summary.total_registered).toBe(ALL_REGISTERED.length)
      expect(summary.tools_by_state.denied).toContain("bash")
      expect(summary.tools_by_state.denied).not.toContain("nmap")
      // nmap is allowed by policy, but is executable only when the host has
      // the binary; on a clean runner it is correctly reported unavailable.
      expect([
        ...summary.tools_by_state.executable,
        ...summary.tools_by_state.unavailable,
        ...summary.tools_by_state.temporarily_unavailable,
      ]).toContain("nmap")
      expect(summary.tools_by_state.executable).toContain("argus-capabilities")

      const bash = JSON.parse((yield* run("recon", { action: "inspect", tool: "bash" }, reconExtra)).output)
      expect(bash.found).toBe(true)
      expect(bash.capability.registered).toBe(true)
      expect(bash.capability.state).toBe("denied")
      expect(bash.capability.permission).toBe("deny")
      expect(bash.capability.permitted).toBe(false)
      expect(bash.capability.executable).toBe(false)
      expect(bash.capability.permission_reason).toContain("resolves to deny")

      const nmap = JSON.parse((yield* run("recon", { action: "inspect", tool: "nmap" }, reconExtra)).output)
      expect(nmap.found).toBe(true)
      expect(nmap.capability.source).toBe("registry")
      expect(nmap.capability.permission).toBe("allow")
      expect(nmap.capability.permitted).toBe(true)
      expect(["executable", "unavailable"]).toContain(nmap.capability.state)
      expect(nmap.capability.executable).toBe(nmap.capability.state === "executable")
      if (!nmap.capability.executable) expect(nmap.capability.reason).toBeTruthy()

      // Inherited restriction from a parent session overrides the vuln-scan role allow.
      const restrictedBash = JSON.parse(
        (
          yield* run("vuln-scan", { action: "inspect", tool: "bash" }, {
            ...reconExtra,
            effectivePermission: Permission.merge(roleRules("vuln-scan"), [
              { permission: "bash", pattern: "*", action: "deny" },
            ]),
          })
        ).output,
      )
      expect(restrictedBash.capability.state).toBe("denied")
      expect(restrictedBash.capability.permission).toBe("deny")
      expect(restrictedBash.capability.executable).toBe(false)

      // Reporter edit is restricted to patterns; attacker is unrestricted.
      const reporterEdit = JSON.parse(
        (
          yield* run("reporter", { action: "inspect", tool: "edit" }, {
            ...reconExtra,
            effectivePermission: roleRules("reporter"),
          })
        ).output,
      )
      expect(reporterEdit.capability.state).toBe("restricted")
      expect(reporterEdit.capability.pattern_scoped).toBe(true)
      expect(reporterEdit.capability.permitted).toBe(true)
      expect(reporterEdit.capability.executable).toBe(false)
      expect(reporterEdit.capability.allowed_patterns).toEqual(["**/evidence/**", "**/reports/**"])

      const attackerBash = JSON.parse(
        (
          yield* run("attacker", { action: "inspect", tool: "bash" }, {
            ...reconExtra,
            effectivePermission: roleRules("attacker"),
          })
        ).output,
      )
      expect(attackerBash.capability.permission).toBe("allow")
      expect(attackerBash.capability.permitted).toBe(true)
      expect(attackerBash.capability.state).not.toBe("denied")

      // Unknown tool: explicit not_registered, no fabricated capability.
      const unknown = JSON.parse(
        (yield* run("recon", { action: "inspect", tool: "definitely-not-a-tool" }, reconExtra)).output,
      )
      expect(unknown.found).toBe(false)
      expect(unknown.capability.tool).toBe("definitely-not-a-tool")
      expect(unknown.capability.registered).toBe(false)
      expect(unknown.capability.state).toBe("not_registered")
      expect(unknown.capability.executable).toBe(false)
      expect(unknown.capability.permitted).toBe(false)
      expect(unknown.error).toContain("not registered")
      for (const suggestion of unknown.suggestions ?? []) {
        expect(ALL_REGISTERED).toContain(suggestion)
      }

      const limited = JSON.parse(
        (yield* run("recon", { action: "list", state: "denied", limit: 2 }, reconExtra)).output,
      )
      expect(limited.success).toBe(true)
      expect(limited.tools.length).toBe(2)
      for (const item of limited.tools) expect(item.state).toBe("denied")
      expect(limited.total_matching).toBe(summary.summary.counts.denied)

      const bad = JSON.parse((yield* run("recon", { action: "exploit" }, reconExtra)).output)
      expect(bad.success).toBe(false)
      expect(bad.error).toContain("Unsupported action")
    }),
  )

  it.instance("generated registry wrappers ask permission before resolving engagement or spawning", () =>
    Effect.gen(function* () {
      const infos = yield* Effect.all(REGISTRY_GENERATED_TOOLS, { concurrency: "unbounded" })
      const nmapInfo = infos.find((info: Tool.Info) => info.id === "nmap")!
      const def = yield* Tool.init(nmapInfo as Tool.Info<any, any>)

      const asks: any[] = []
      const ctx = makeCtx("recon", {}, asks)
      const result = yield* def.execute({ target: "127.0.0.1" }, ctx)
      expect(asks.length).toBe(1)
      expect(asks[0].permission).toBe("nmap")
      expect(asks[0].patterns).toEqual(["*"])
      expect(asks[0].always).toEqual(["*"])
      // No Session.Service in this test layer: the wrapper reached engagement
      // resolution after asking, and refused instead of spawning.
      expect(result.metadata.success).toBe(false)
      expect(result.output).toContain("no session context")

      const deniedAsks: any[] = []
      const deniedCtx = makeCtx("recon", {}, deniedAsks)
      deniedCtx.ask = (req: any) => {
        deniedAsks.push(req)
        return Effect.die(new Error("permission denied by test"))
      }
      const exit = yield* Effect.exit(def.execute({ target: "127.0.0.1" }, deniedCtx))
      expect(Exit.isFailure(exit)).toBe(true)
      expect(deniedAsks.length).toBe(1)
      expect(deniedAsks[0].permission).toBe("nmap")
    }),
  )
})

test("catalogue shape does not depend on nmap spec lookup", () => {
  // Reference NMAP to keep the registry metadata assertion explicit even if
  // nmap is moved between phases/risk tiers later: it must stay a registry tool.
  expect(NMAP.id).toBe("nmap")
  expect(REGISTRY_TOOL_SPECS.some((spec) => spec.id === "nmap")).toBe(true)
})
