/**
 * Security subagent roster — single source of truth for Argus's cyber roles.
 *
 * `src/agent/agent.ts` builds the permission rulesets from this data, and
 * `src/argus/commands/doctor.ts` renders `describePermissionSurface()` from
 * those same rules, so the doctor can never describe a role differently from
 * the one that is registered.
 *
 * Tool access is derived from the canonical registry
 * (`@/tool/argus-tools.generated`, itself generated from
 * `tool_definitions.TOOLS`): roles name no scanner by hand, so adding a tool
 * to the registry automatically reaches the roles allowed to call it.
 *
 * Per docs/cyber-harness-plan.md (Q-1): `vuln-scan` bash is auto-allowed.
 * `reporter` may write only under evidence/ and reports/ (Q-2).
 * `attacker` is unrestricted: all tools, phases and risk tiers are allowed.
 */

import { REGISTRY_TOOL_SPECS } from "@/tool/argus-tools.specs.generated"
import {
  RADIOCHRON_READ_TOOLS,
  RADIOCHRON_STATE_TOOLS,
  radiochronToolId,
} from "@/argus/integrations/radiochron"
import { MCPAD_OPTIONAL_WRITE_TOOL_NAMES, mcpadToolId } from "@/argus/integrations/mcpad"

export type PermissionAction = "allow" | "ask" | "deny"
export type PermissionRule = PermissionAction | Record<string, PermissionAction>

export interface SecurityRole {
  readonly name: "recon" | "vuln-scan" | "attacker" | "verifier" | "reporter" | "code-refactor"
  /** `all` so the role is selectable with Tab and callable as a subagent. */
  readonly mode: "all"
  /** Description shown in the agent picker; also states the tool policy. */
  readonly description: string
  /** Rules merged on top of the default agent ruleset. */
  readonly permission: Record<string, PermissionRule>
}

/**
 * Render a role's ruleset as `allow: … | ask: … | deny: …`, derived from the
 * rules themselves rather than a hand-written summary. `doctor` prints this,
 * so editing a permission changes the report and drift cannot hide behind a
 * stale prose line.
 */
export function describePermissionSurface(permission: Record<string, PermissionRule>): string {
  const groups: Record<PermissionAction, string[]> = { allow: [], ask: [], deny: [] }
  for (const [tool, rule] of Object.entries(permission)) {
    if (typeof rule === "string") {
      groups[rule].push(tool)
      continue
    }
    // Nested pattern map, e.g. reporter's edit: { "*": "deny", "**/evidence/**": "allow" }.
    for (const action of ["allow", "ask", "deny"] as const) {
      const patterns = Object.keys(rule).filter((pattern) => rule[pattern] === action)
      if (patterns.length > 0) groups[action].push(`${tool}(${patterns.join(", ")})`)
    }
  }
  return (["allow", "ask", "deny"] as const)
    .map((action) => {
      const tools = groups[action].sort()
      return `${action}: ${tools.length > 0 ? tools.join(", ") : "none"}`
    })
    .join(" | ")
}

/**
 * Every *classified* executable registry tool, for the vulnerability scanner.
 *
 * `unclassified` tools (no declared risk tier) are never auto-allowed: an
 * unknown risk level must not silently become low risk. Classifying a tool
 * in the registry is what unlocks it here.
 */
function classifiedToolAllow(): Record<string, PermissionRule> {
  const allow: Record<string, PermissionRule> = {}
  for (const spec of REGISTRY_TOOL_SPECS) {
    if (spec.risk === "unclassified") continue
    allow[spec.id] = "allow"
  }
  return allow
}

/**
 * Verification tools: a deliberately narrower set than the scanner's.
 *
 * The verifier re-runs the minimal request behind a candidate finding — it
 * observes and re-probes, it does not exploit. So unlike vuln-scan it gets:
 * low/medium risk only (no sqlmap/commix-style injectors, no cloud-metadata
 * probing), recon/scan/deep_scan phases only (no post-exploit, no
 * report/analyze engines), and no state-modifying auth or storage tools
 * (register/login create accounts, bucket-upload writes objects).
 */
const VERIFIER_EXCLUDED_TOOLS: ReadonlySet<string> = new Set([
  "register",
  "login",
  "bucket-upload",
])

const VERIFIER_PHASES: ReadonlySet<string> = new Set(["recon", "scan", "deep_scan"])

function verifierToolAllow(): Record<string, PermissionRule> {
  const allow: Record<string, PermissionRule> = {}
  for (const spec of REGISTRY_TOOL_SPECS) {
    if (spec.risk !== "low" && spec.risk !== "medium") continue
    if (!spec.phases.some((p) => VERIFIER_PHASES.has(p))) continue
    if (VERIFIER_EXCLUDED_TOOLS.has(spec.id)) continue
    allow[spec.id] = "allow"
  }
  // The dedicated finding verifier is always in scope for the verifier role.
  const findingVerifier = REGISTRY_TOOL_SPECS.find((s) => s.id === "finding-verifier")
  if (findingVerifier && findingVerifier.risk !== "unclassified") {
    allow[findingVerifier.id] = "allow"
  }
  return allow
}

/**
 * Read-only, low-risk recon-phase tools: the recon role maps the surface
 * with these instead of composing raw bash. Active scanners, port scans and
 * anything above low risk stay out — recon observes, it does not probe.
 * nmap is explicitly granted for recon (programme Milestone 3 example): it
 * is a medium-risk active port scanner, so the risk filter excludes it by
 * default and the named allow below is what makes it reachable.
 */
function reconToolAllow(): Record<string, PermissionRule> {
  const allow: Record<string, PermissionRule> = {}
  for (const spec of REGISTRY_TOOL_SPECS) {
    if (spec.phases.includes("recon") && spec.risk === "low") allow[spec.id] = "allow"
  }
  allow.nmap = "allow"
  return allow
}

/** Report-production engine tools (report phase, classified risk). */
const REPORT_PHASES: ReadonlySet<string> = new Set(["report"])

function reportToolAllow(): Record<string, PermissionRule> {
  const allow: Record<string, PermissionRule> = {}
  for (const spec of REGISTRY_TOOL_SPECS) {
    if (spec.risk === "unclassified") continue
    if (spec.phases.some((p) => REPORT_PHASES.has(p))) allow[spec.id] = "allow"
  }
  return allow
}

/**
 * Repository scan and static-analysis tools for the code-refactor role:
 * classified registry tools whose phases are repo_scan or source_analysis
 * (semgrep, bandit, gitleaks, eslint, ...). Derived from the registry so a
 * newly classified static-analysis tool reaches the role automatically, and
 * unclassified tools never do.
 */
const REPOSCAN_PHASES: ReadonlySet<string> = new Set(["repo_scan", "source_analysis"])

function repoScanToolAllow(): Record<string, PermissionRule> {
  const allow: Record<string, PermissionRule> = {}
  for (const spec of REGISTRY_TOOL_SPECS) {
    if (spec.risk === "unclassified") continue
    if (spec.phases.some((p) => REPOSCAN_PHASES.has(p))) allow[spec.id] = "allow"
  }
  return allow
}

/** RadioChron read-only diagnostic tools (no local-state changes). */
function radiochronReadAllow(): Record<string, PermissionRule> {
  const allow: Record<string, PermissionRule> = {}
  for (const tool of RADIOCHRON_READ_TOOLS) allow[radiochronToolId(tool)] = "allow"
  return allow
}

/** RadioChron local-state tools (journal recording / BLE history reset/add). */
function radiochronStateRules(action: PermissionAction): Record<string, PermissionRule> {
  const rules: Record<string, PermissionRule> = {}
  for (const tool of RADIOCHRON_STATE_TOOLS) rules[radiochronToolId(tool)] = action
  return rules
}

/**
 * mcpAD read-only AD/LDAP audit tools use the `mcpad_*` wildcard; the optional
 * server-opt-in write tools are listed after it so their rule wins.
 */
function mcpadRules(readAction: PermissionAction, writeAction: PermissionAction): Record<string, PermissionRule> {
  const rules: Record<string, PermissionRule> = { "mcpad_*": readAction }
  for (const tool of MCPAD_OPTIONAL_WRITE_TOOL_NAMES) rules[mcpadToolId(tool)] = writeAction
  return rules
}

/** Pentester-MCP wrapper tools; allowed only for active scan/exploitation roles. */
function pentesterAllow(): Record<string, PermissionRule> {
  return { "pentester_*": "allow" }
}

export const SECURITY_ROLES: readonly SecurityRole[] = [
  {
    name: "recon",
    mode: "all",
    description:
      "Read-only reconnaissance subagent. Maps the in-scope attack surface with grep/glob/read, in-scope page fetches, and the recon tools (nmap, httpx, katana, whatweb, ...). Runs no state-modifying bash and never edits files.",
    permission: {
      "*": "deny",
      "argus-capabilities": "allow",
      "argus-collaboration": "allow",
      "argus-intelligence": "allow",
      "argus-repair": "allow",
      "argus-history": "allow",
      skill: "allow",
      grep: "allow",
      glob: "allow",
      list: "allow",
      read: "allow",
      webfetch: "allow",
      websearch: "allow",
      // Twinjar (external MCP): authenticated traffic inspection only. Recon
      // may check availability, pair a browser and read recorded requests; it
      // cannot replay or compare (that belongs to attacker/verifier).
      twinjar_status: "allow",
      twinjar_connect_browser: "allow",
      twinjar_list_requests: "allow",
      twinjar_get_request: "allow",
      // RadioChron (external MCP): read-only Wi-Fi/BLE diagnostics. Local
      // journal/history changes stay out of recon.
      ...radiochronReadAllow(),
      // mcpAD (external MCP): read-only AD/LDAP audit; optional writes denied.
      ...mcpadRules("allow", "deny"),
      ...reconToolAllow(),
    },
  },
  {
    name: "vuln-scan",
    mode: "all",
    description:
      "Vulnerability scanning subagent. Calls the native scanner tools (nuclei, nmap, semgrep, ...) like any other tool, or drives scanner CLIs over bash, and reads their output. Bash is auto-allowed by design (plan Q-1); stay strictly inside the engagement scope and log every command.",
    permission: {
      "*": "deny",
      "argus-capabilities": "allow",
      "argus-collaboration": "allow",
      "argus-intelligence": "allow",
      "argus-repair": "allow",
      "argus-history": "allow",
      skill: "allow",
      // Bash is allowed without an interactive approval for every command
      // pattern (plan Q-1). The native shell does not independently apply the
      // worker's target-scope validator to arbitrary command strings, so scope
      // here is instructed by the prompt, not enforced by the tool. Do not
      // describe this grant as scope-validated.
      bash: "allow",
      read: "allow",
      grep: "allow",
      glob: "allow",
      list: "allow",
      webfetch: "allow",
      websearch: "allow",
      // Twinjar (external MCP): read recorded authenticated traffic while
      // scanning. Replay/compare stay with attacker and verifier.
      twinjar_status: "allow",
      twinjar_list_requests: "allow",
      twinjar_get_request: "allow",
      // RadioChron (external MCP): read-only wireless/BLE diagnostics.
      ...radiochronReadAllow(),
      // mcpAD (external MCP): read-only AD/LDAP audit; optional writes denied.
      ...mcpadRules("allow", "deny"),
      // Pentester-MCP (external MCP): scanner/exploitation wrappers are in scope
      // for the vulnerability-scanning role; every call still needs engagement
      // binding and target-argument scope checks.
      ...pentesterAllow(),
      ...classifiedToolAllow(),
    },
  },
  {
    name: "attacker",
    mode: "all",
    description:
      "Active exploitation subagent with unrestricted access to every tool — including all high-risk and destructive capabilities. Turns candidate findings into concrete, reproducible impacts using injectors, auth flows, uploads, browser testing and post-exploit probes. Respects scope, rate limits and destructive-action logging.",
    permission: {
      // Unrestricted: every permission, tool, phase and risk tier is allowed.
      // The derived registry list below is redundant with `*` but keeps the
      // allow surface self-documenting (doctor enumerates it) and guards
      // against any future rule-ordering change. argus-intelligence is a
      // native tool outside the registry, so it is listed explicitly.
      "*": "allow",
      // Delegation is an explicit grant in this harness, not something the
      // wildcard implies: `deriveSubagentSessionPermission` and the task tool's
      // tool toggles both look for a literal `task` rule. Without this line an
      // attacker child received `task: deny` and could not create a grandchild
      // (programme milestone 2, AC2.2). Roles that keep `*: deny` (recon,
      // verifier, reporter) still cannot delegate.
      task: "allow",
      "argus-capabilities": "allow",
      "argus-collaboration": "allow",
      "argus-intelligence": "allow",
      "argus-repair": "allow",
      "argus-history": "allow",
      skill: "allow",
      // Twinjar (external MCP): explicit entries keep the allow surface
      // self-documenting alongside the `*` wildcard. Twinjar's own send
      // permission (Nothing / Reads / Anything) is still the hard gate.
      twinjar_status: "allow",
      twinjar_connect_browser: "allow",
      twinjar_list_requests: "allow",
      twinjar_get_request: "allow",
      twinjar_send_request: "allow",
      twinjar_compare_accounts: "allow",
      // RadioChron (external MCP): read-only diagnostics plus local journal/BLE
      // history state tools. Target-bearing calls still pass the scope gate.
      ...radiochronReadAllow(),
      ...radiochronStateRules("allow"),
      // mcpAD (external MCP): audit tools allowed; optional write tools require
      // approval and still require the server operator's MCPAD_ALLOW_WRITE=1.
      ...mcpadRules("allow", "ask"),
      // Pentester-MCP (external MCP): 312 wrappers, bound and scope-checked.
      ...pentesterAllow(),
      ...classifiedToolAllow(),
    },
  },
  {
    name: "verifier",
    mode: "all",
    description:
      "Finding verification subagent. Calls the native scanner and verification tools (or re-runs the minimal request or command) behind a candidate finding and reports whether it reproduces. Never marks a finding confirmed without an attached evidence artifact.",
    permission: {
      "*": "deny",
      "argus-capabilities": "allow",
      "argus-collaboration": "allow",
      "argus-intelligence": "allow",
      "argus-repair": "allow",
      "argus-history": "allow",
      skill: "allow",
      // Same qualification as vuln-scan: the shell is not a scope validator.
      // Re-running a command is gated by the engagement prompt, not by the
      // worker's target-scope enforcement.
      bash: "allow",
      read: "allow",
      grep: "allow",
      glob: "allow",
      list: "allow",
      webfetch: "allow",
      websearch: "allow",
      // Twinjar (external MCP): independent reproduction can read recorded
      // traffic and replay/compare, but every send is approval-gated here and
      // remains subject to Twinjar's own send permission.
      twinjar_status: "allow",
      twinjar_list_requests: "allow",
      twinjar_get_request: "allow",
      twinjar_send_request: "ask",
      twinjar_compare_accounts: "ask",
      // RadioChron (external MCP): independent read-only wireless diagnostics;
      // local state changes require approval.
      ...radiochronReadAllow(),
      ...radiochronStateRules("ask"),
      // mcpAD (external MCP): independent read-only AD audit; optional writes
      // require approval and the server's own MCPAD_ALLOW_WRITE=1 opt-in.
      ...mcpadRules("allow", "ask"),
      ...verifierToolAllow(),
    },
  },
  {
    name: "reporter",
    mode: "all",
    description:
      "Report-writing subagent. Turns verified findings into report sections. Writes only under the engagement evidence directory and reports/; every claim must cite an evidence file.",
    permission: {
      "*": "deny",
      "argus-capabilities": "allow",
      "argus-collaboration": "allow",
      "argus-intelligence": "allow",
      "argus-repair": "allow",
      "argus-history": "allow",
      skill: "allow",
      read: "allow",
      grep: "allow",
      glob: "allow",
      list: "allow",
      edit: {
        "*": "deny",
        "**/evidence/**": "allow",
        "**/reports/**": "allow",
      },
      ...reportToolAllow(),
    },
  },
  {
    name: "code-refactor",
    mode: "all",
    description:
      "Code editing subagent for Argus defects. For autonomous repairs the runtime creates an isolated git clone on a dedicated repair/<id> branch and confines bash in an OS sandbox (writes only inside the repair workspace plus a private temp dir; no network; an existing repository's refs/config/hooks are not writable). Allowed: read, edit, test and a local commit on the repair branch. Prohibited and refused: push, merge, rebase, tag, branch switching, touching the original repository, and delegating to child agents.",
    permission: {
      "*": "deny",
      "argus-capabilities": "allow",
      "argus-collaboration": "allow",
      "argus-intelligence": "allow",
      "argus-repair": "allow",
      "argus-history": "allow",
      skill: "allow",
      bash: "allow",
      read: "allow",
      glob: "allow",
      grep: "allow",
      list: "allow",
      edit: "allow",
      ...repoScanToolAllow(),
    },
  },
]
