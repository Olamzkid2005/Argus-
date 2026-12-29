/**
 * Runtime capability catalogue for Argus agents.
 *
 * Every answer in this module is derived from live runtime state, never from a
 * hand-written list or model claim:
 *
 * - registered tools come from the canonical tool registry (the 88 generated
 *   registry tools, built-ins, plugins and connected MCP tools);
 * - enabled tools come from the tool surface the runtime exposes for the
 *   current model/provider/agent;
 * - installed/available status comes from the existing native availability
 *   probes (`checkNativeAvailability` / `checkNativeInstallation`);
 * - permitted status comes from the existing permission evaluator against the
 *   agent role and the derived session rules (parent restrictions included);
 * - temporarily unavailable status comes from the existing circuit breaker.
 *
 * The catalogue never grants execution. `authorization.grants_execution` is
 * always false: execution still goes through the permission-checked tool path.
 */
import type { PermissionV1 } from "@opencode-ai/core/v1/permission"
import { Wildcard } from "@opencode-ai/core/util/wildcard"
import { Permission } from "@/permission"
import type { RegistryToolSpec } from "@/tool/argus-tools"
import {
  checkNativeAvailability,
  checkNativeInstallation,
  inspectNativeTemporarilyUnavailable,
} from "@/tool/argus-tools"
import { REGISTRY_TOOL_SPECS } from "@/tool/argus-tools.specs.generated"

/** Built-in OpenCode/Argus tool ids outside the generated registry. */
export const BUILTIN_TOOL_IDS: readonly string[] = [
  "invalid",
  "question",
  "bash",
  "read",
  "glob",
  "grep",
  "edit",
  "write",
  "task",
  "webfetch",
  "todowrite",
  "argus-capabilities",
  "argus-intelligence",
  "argus-collaboration",
  "argus-repair",
  "argus-history",
  "websearch",
  "skill",
  "apply_patch",
  "lsp",
  "plan_exit",
]

const BUILTIN_SET = new Set(BUILTIN_TOOL_IDS)
const EDIT_TOOL_IDS = new Set(["edit", "write", "apply_patch"])

export type CapabilityState =
  | "executable"
  | "requires_approval"
  | "restricted"
  | "denied"
  | "temporarily_unavailable"
  | "unavailable"
  | "disabled"
  | "not_registered"

export type CapabilitySource = "registry" | "builtin" | "mcp" | "custom" | "unknown"
export type CapabilityPermission = "allow" | "deny" | "ask" | "unknown"

export interface CapabilityPattern {
  pattern: string
  action: "allow" | "ask" | "deny"
}

export interface ToolCapability {
  tool: string
  registered: boolean
  source: CapabilitySource
  enabled: boolean
  installed: boolean
  available: boolean
  permission: CapabilityPermission
  permission_key: string | null
  permitted: boolean
  requires_approval: boolean
  pattern_scoped: boolean
  /** Allow patterns that genuinely permit at least one input (not wholly shadowed later). */
  allowed_patterns: string[]
  /** Ask patterns that genuinely require approval for at least one input. */
  approval_patterns: string[]
  /** Every allow rule pattern in the ordered chain, before shadow filtering. */
  candidate_allowed_patterns: string[]
  /** Every ask rule pattern in the ordered chain, before shadow filtering. */
  candidate_approval_patterns: string[]
  patterns: CapabilityPattern[]
  temporarily_unavailable: boolean
  executable: boolean
  state: CapabilityState
  reason: string
  enabled_reason: string
  permission_reason: string
  installation_reason: string
  availability_reason: string
  temporary_reason: string
  phases: string[]
  risk: string
  command_only: boolean
  required_env: string[]
  dependencies: string[]
}

export interface CapabilitySummary {
  role: string
  total_registered: number
  counts: Record<CapabilityState, number>
  executable: string[]
  requires_approval: string[]
  restricted: string[]
  denied: string[]
  unavailable: string[]
  temporarily_unavailable: string[]
  disabled: string[]
}

export interface CapabilityCatalogue {
  role: string
  source: "runtime"
  authorization: { grants_execution: false }
  summary: CapabilitySummary
  tools: ToolCapability[]
}

export interface CapabilityCatalogueInput {
  role: string
  /** Effective permission ruleset: agent role rules plus any session/parent rules. */
  rules: PermissionV1.Ruleset
  /** Tool ids the runtime has registered (registry tools, built-ins, MCP, plugins). */
  registeredTools: readonly string[]
  /** Tool ids enabled for this model/provider/agent; defaults to registeredTools. */
  enabledTools?: readonly string[]
  /** Ids of connected MCP tools, for source classification. */
  mcpTools?: readonly string[]
  /** Registry metadata source; defaults to the generated 88-tool registry. */
  registrySpecs?: readonly RegistryToolSpec[]
  /** How to determine whether a registry tool can run now. */
  availabilityReason?: (spec: RegistryToolSpec) => string | null
  /** How to determine whether a registry tool's binaries/scripts/deps exist. */
  installationReason?: (spec: RegistryToolSpec) => string | null
  /** Read-only circuit-breaker status probe: returns a reason when temporarily unavailable. */
  health?: (tool: string) => string | null
  /** Platform used for wildcard pattern analysis (Windows matching uses JavaScript regex /i case equivalence); defaults to process.platform. */
  platform?: NodeJS.Platform
}

/**
 * Status-only health inspection. Building a catalogue must never acquire the
 * half-open probe: only the real invocation preflight may reserve it.
 */
function defaultHealth(tool: string): string | null {
  return inspectNativeTemporarilyUnavailable(tool)
}

function describeRule(rule: PermissionV1.Rule): string {
  return `${rule.permission}(${rule.pattern})=${rule.action}`
}

/**
 * Ordered effective rules for one tool's permission key.
 *
 * `Permission.evaluate` resolves with `findLast`: the last rule matching both
 * the permission key and the input pattern wins. Rules that share a permission
 * key and an exact pattern are collapsed to their last occurrence, while the
 * relative order of different patterns is preserved. Each wildcard permission
 * name is applied to the concrete key (e.g. `ba*` and `b?sh` both apply to
 * `bash`). Callers describe this ordered chain instead of evaluating each
 * glob string as if it were a representative command.
 */
function collectEffectiveRules(permissionKey: string, rules: PermissionV1.Ruleset): CapabilityPattern[] {
  const ordered: CapabilityPattern[] = []
  for (const rule of rules) {
    if (!Wildcard.match(permissionKey, rule.permission)) continue
    const existing = ordered.findIndex((item) => item.pattern === rule.pattern)
    if (existing !== -1) ordered.splice(existing, 1)
    ordered.push({ pattern: rule.pattern, action: rule.action })
  }
  return ordered
}

/**
 * Canonical form used for pattern analysis, matching how `Wildcard.match`
 * treats the pattern shape on every platform: backslashes are converted to
 * forward slashes and repeated `*` tokens are collapsed because they are
 * language-equivalent to one `*`.
 */
function normalizeGlobPattern(pattern: string): string {
  return pattern.replaceAll("\\", "/").replace(/\*+/g, "*")
}

/**
 * Build the literal equivalence map for the case-insensitive regex flags
 * (`/i`, non-Unicode) that `Wildcard.match` uses on Windows. Equivalence is
 * decided by the runtime regex engine itself, not by `toLowerCase()` or
 * `toUpperCase()`: for example `σ` and final sigma `ς` match each other under
 * `/i`, while `k` and the Kelvin sign `K` do not. Each literal maps to the
 * first code unit in its regex equivalence class.
 */
function buildRegexCaseEquivalenceMap(patterns: readonly string[]): Map<string, string> {
  const literals = new Set<string>()
  for (const pattern of patterns) {
    for (let index = 0; index < pattern.length; index++) {
      const char = pattern[index]!
      if (char !== "*" && char !== "?") literals.add(char)
    }
  }
  const representatives: string[] = []
  const matchers = new Map<string, RegExp>()
  const equivalence = new Map<string, string>()
  for (const char of literals) {
    const matcher = new RegExp("^" + char.replace(/[.+^${}()|[\]\\]/g, "\\$&") + "$", "si")
    let representative = representatives.find(
      (existing) => matcher.test(existing) && matchers.get(existing)!.test(char),
    )
    if (representative === undefined) {
      representative = char
      representatives.push(char)
      matchers.set(char, matcher)
    }
    equivalence.set(char, representative)
  }
  return equivalence
}

/** Replace literal code units with their regex `/i` equivalence-class representative. */
function foldPatternCase(pattern: string, equivalence: ReadonlyMap<string, string>): string {
  let folded = ""
  for (let index = 0; index < pattern.length; index++) {
    const char = pattern[index]!
    folded += char === "*" || char === "?" ? char : (equivalence.get(char) ?? char)
  }
  return folded
}

/**
 * True when `candidate` matches at least one input that no blocker pattern
 * matches, for the `*` / `?` glob semantics used by `Wildcard.match`. The
 * candidate and every blocker are walked together as NFAs until a
 * counterexample input is found (returns true) or the product automaton is
 * exhausted (returns false). This accounts for the union of all blockers,
 * not only a single blocker that covers the candidate on its own. Patterns use
 * the same slash normalization and Windows regex `/i` character equivalence
 * as the real wildcard matcher.
 */
function patternHasReachableInput(candidate: string, blockers: readonly string[], caseInsensitive: boolean): boolean {
  const candidatePattern = normalizeGlobPattern(candidate)
  const blockerPatterns = blockers.map(normalizeGlobPattern)
  if (blockerPatterns.length === 0) return true
  let c = candidatePattern
  let unique: string[]
  if (caseInsensitive) {
    const equivalence = buildRegexCaseEquivalenceMap([candidatePattern, ...blockerPatterns])
    c = foldPatternCase(candidatePattern, equivalence)
    unique = [...new Set(blockerPatterns.map((pattern) => foldPatternCase(pattern, equivalence)))]
  } else {
    unique = [...new Set(blockerPatterns)]
  }
  if (unique.includes("*") || unique.includes(c)) return false
  const closure = (pattern: string, states: Set<number>) => {
    const out = new Set(states)
    const pending = [...states]
    while (pending.length > 0) {
      const index = pending.pop()!
      if (pattern[index] === "*" && !out.has(index + 1)) {
        out.add(index + 1)
        pending.push(index + 1)
      }
    }
    return out
  }
  const step = (pattern: string, states: Set<number>, input: string) => {
    const out = new Set<number>()
    for (const index of states) {
      const token = pattern[index]
      if (token === undefined) continue
      if (token === "*") out.add(index)
      else if (token === "?" || token === input) out.add(index + 1)
    }
    return closure(pattern, out)
  }
  const literals = new Set<string>()
  for (const value of [c, ...unique]) {
    for (const char of value) {
      if (char !== "*" && char !== "?") literals.add(char)
    }
  }
  let other = "\u0000"
  while (literals.has(other)) other += "\u0000"
  const alphabet = [...literals, other]
  const patterns = [c, ...unique]
  const accepts = (index: number, states: Set<number>) => states.has(patterns[index]!.length)
  const keyOf = (states: Set<number>[]) =>
    states.map((set) => [...set].sort((x, y) => x - y).join(",")).join("|")
  const start = patterns.map((pattern) => closure(pattern, new Set([0])))
  const queue: Array<Set<number>[]> = [start]
  const seen = new Set<string>([keyOf(start)])
  while (queue.length > 0) {
    const states = queue.pop()!
    const blocked = unique.some((_, index) => accepts(index + 1, states[index + 1]!))
    if (accepts(0, states[0]!) && !blocked) return true
    for (const char of alphabet) {
      const next = patterns.map((pattern, index) => step(pattern, states[index]!, char))
      if (next[0]!.size === 0) continue
      const key = keyOf(next)
      if (seen.has(key)) continue
      seen.add(key)
      queue.push(next)
    }
  }
  return false
}

/** True when later rules with a different action collectively shadow this pattern. */
function shadowedByLaterRule(
  patterns: CapabilityPattern[],
  index: number,
  action: "allow" | "ask",
  caseInsensitive: boolean,
): boolean {
  const candidate = patterns[index]!
  const blockers: string[] = []
  for (let later = index + 1; later < patterns.length; later++) {
    const rule = patterns[later]!
    if (rule.action === action) continue
    blockers.push(rule.pattern)
  }
  return !patternHasReachableInput(candidate.pattern, blockers, caseInsensitive)
}

function describeRules(patterns: CapabilityPattern[]): string {
  return patterns.length > 0
    ? patterns.map((item) => `${item.pattern}=${item.action}`).join(" -> ")
    : "none"
}

const RULE_PRECEDENCE_NOTE =
  "rules are in evaluation order and the last matching rule wins; a later rule can narrow an earlier allow pattern"

function unknownCapability(role: string, tool: string): ToolCapability {
  return {
    tool,
    registered: false,
    source: "unknown",
    enabled: false,
    installed: false,
    available: false,
    permission: "unknown",
    permission_key: null,
    permitted: false,
    requires_approval: false,
    pattern_scoped: false,
    allowed_patterns: [],
    approval_patterns: [],
    candidate_allowed_patterns: [],
    candidate_approval_patterns: [],
    patterns: [],
    temporarily_unavailable: false,
    executable: false,
    state: "not_registered",
    reason: `Tool '${tool}' is not in the registered tool catalogue for role '${role}'.`,
    enabled_reason: "Not registered.",
    permission_reason: "Not registered.",
    installation_reason: "Not registered.",
    availability_reason: "Not registered.",
    temporary_reason: "",
    phases: [],
    risk: "",
    command_only: false,
    required_env: [],
    dependencies: [],
  }
}

function buildEntry(input: {
  tool: string
  role: string
  rules: PermissionV1.Ruleset
  enabled: boolean
  source: CapabilitySource
  spec: RegistryToolSpec | undefined
  availabilityReason: (spec: RegistryToolSpec) => string | null
  installationReason: (spec: RegistryToolSpec) => string | null
  health: (tool: string) => string | null
  caseInsensitivePatterns: boolean
}): ToolCapability {
  const { tool, role, rules, enabled, source, spec, caseInsensitivePatterns } = input
  const permissionKey = EDIT_TOOL_IDS.has(tool) ? "edit" : tool
  const verdict = Permission.evaluate(permissionKey, "*", rules)
  const patterns = collectEffectiveRules(permissionKey, rules)
  const candidateAllowedPatterns = patterns
    .filter((item) => item.action === "allow" && item.pattern !== "*")
    .map((item) => item.pattern)
  const candidateApprovalPatterns = patterns
    .filter((item) => item.action === "ask" && item.pattern !== "*")
    .map((item) => item.pattern)
  // A candidate allow/ask rule only counts when at least one input can reach
  // it: the union of all later rules with a different action must leave some
  // input unmatched. For example `git *` allow followed by `*` deny permits
  // no command, and `foo*` allow followed by both `foo` deny and `foo?*` deny
  // permits no input even though neither denial covers `foo*` alone.
  const allowedPatterns = patterns
    .map((item, index) => ({ item, index }))
    .filter(
      ({ item, index }) =>
        item.action === "allow" &&
        item.pattern !== "*" &&
        !shadowedByLaterRule(patterns, index, "allow", caseInsensitivePatterns),
    )
    .map(({ item }) => item.pattern)
  const approvalPatterns = patterns
    .map((item, index) => ({ item, index }))
    .filter(
      ({ item, index }) =>
        item.action === "ask" &&
        item.pattern !== "*" &&
        !shadowedByLaterRule(patterns, index, "ask", caseInsensitivePatterns),
    )
    .map(({ item }) => item.pattern)
  const patternScoped = verdict.action !== "allow" && allowedPatterns.length > 0
  const orderedRules = describeRules(patterns)

  let installationReason = ""
  let availabilityReason = ""
  if (spec) {
    installationReason = input.installationReason(spec) ?? ""
    availabilityReason = input.availabilityReason(spec) ?? ""
  }
  const installed = spec ? installationReason === "" : true
  const temporaryReason = input.health(tool) ?? ""
  const temporarilyUnavailable = temporaryReason !== ""
  const available = enabled && installed && availabilityReason === "" && !temporarilyUnavailable

  let enabledReason = ""
  if (!enabled) {
    enabledReason = spec?.commandOnly
      ? "Command-only tool: runs only through explicit slash-command workflows (/assess, /recon, /blitz), not the conversational tool catalogue."
      : "Not enabled in the current runtime (model/provider, command-only policy or runtime flags)."
  }

  let permissionReason = ""
  if (verdict.action === "ask") {
    permissionReason = `Approval required for role '${role}': ${permissionKey} resolves to ask via rule ${describeRule(verdict)}. Effective rules in order: ${orderedRules} (${RULE_PRECEDENCE_NOTE}).`
  } else if (verdict.action === "deny" && patternScoped) {
    permissionReason = `Restricted for role '${role}': ${permissionKey} resolves to deny at whole-tool scope. Effective rules in order: ${orderedRules} (${RULE_PRECEDENCE_NOTE}); do not assume every input matching an allow pattern is allowed.`
  } else if (verdict.action === "deny" && candidateAllowedPatterns.length > 0) {
    permissionReason = `Permission denied for role '${role}': ${permissionKey} resolves to deny via rule ${describeRule(verdict)}. Candidate allow patterns (${candidateAllowedPatterns.join(", ")}) are wholly shadowed by later broader rules and permit no input. Effective rules in order: ${orderedRules} (${RULE_PRECEDENCE_NOTE}).`
  } else if (verdict.action === "deny") {
    permissionReason = `Permission denied for role '${role}': ${permissionKey} resolves to deny via rule ${describeRule(verdict)}. Effective rules in order: ${orderedRules}.`
  } else if (approvalPatterns.length > 0) {
    permissionReason = `Allowed for role '${role}' at whole-tool scope, with approval required for some inputs (${approvalPatterns.join(", ")}). Effective rules in order: ${orderedRules} (${RULE_PRECEDENCE_NOTE}).`
  }

  const reasons: string[] = []
  if (enabledReason) reasons.push(enabledReason)
  if (permissionReason) reasons.push(permissionReason)
  if (installationReason) reasons.push(installationReason)
  if (availabilityReason && availabilityReason !== installationReason) reasons.push(availabilityReason)
  if (temporaryReason) reasons.push(temporaryReason)

  let state: CapabilityState
  if (!enabled) state = "disabled"
  else if (verdict.action === "deny" && !patternScoped) state = "denied"
  else if (verdict.action === "ask") state = "requires_approval"
  else if (patternScoped) state = "restricted"
  else if (temporarilyUnavailable) state = "temporarily_unavailable"
  else if (!installed || availabilityReason !== "") state = "unavailable"
  else state = "executable"

  const executable =
    state === "executable" &&
    verdict.action === "allow" &&
    enabled &&
    installed &&
    availabilityReason === "" &&
    !temporarilyUnavailable

  return {
    tool,
    registered: true,
    source,
    enabled,
    installed,
    available,
    permission: verdict.action,
    permission_key: permissionKey,
    permitted: verdict.action === "allow" || patternScoped,
    requires_approval: verdict.action === "ask",
    pattern_scoped: patternScoped,
    allowed_patterns: allowedPatterns,
    approval_patterns: approvalPatterns,
    candidate_allowed_patterns: candidateAllowedPatterns,
    candidate_approval_patterns: candidateApprovalPatterns,
    patterns,
    temporarily_unavailable: temporarilyUnavailable,
    executable,
    state,
    reason: reasons[0] ?? "",
    enabled_reason: enabledReason,
    permission_reason: permissionReason,
    installation_reason: installationReason,
    availability_reason: availabilityReason,
    temporary_reason: temporaryReason,
    phases: spec ? [...spec.phases] : [],
    risk: spec?.risk ?? "",
    command_only: spec?.commandOnly === true,
    required_env: spec ? [...spec.requiredEnv] : [],
    dependencies: spec ? [...spec.dependencies] : [],
  }
}

function emptyCounts(): Record<CapabilityState, number> {
  return {
    executable: 0,
    requires_approval: 0,
    restricted: 0,
    denied: 0,
    temporarily_unavailable: 0,
    unavailable: 0,
    disabled: 0,
    not_registered: 0,
  }
}

function summarize(role: string, tools: ToolCapability[]): CapabilitySummary {
  const counts = emptyCounts()
  const groups: Record<CapabilityState, string[]> = {
    executable: [],
    requires_approval: [],
    restricted: [],
    denied: [],
    temporarily_unavailable: [],
    unavailable: [],
    disabled: [],
    not_registered: [],
  }
  for (const entry of tools) {
    counts[entry.state]++
    groups[entry.state].push(entry.tool)
  }
  for (const list of Object.values(groups)) list.sort()
  return {
    role,
    total_registered: tools.length,
    counts,
    executable: groups.executable,
    requires_approval: groups.requires_approval,
    restricted: groups.restricted,
    denied: groups.denied,
    unavailable: groups.unavailable,
    temporarily_unavailable: groups.temporarily_unavailable,
    disabled: groups.disabled,
  }
}

/**
 * Build a fresh capability catalogue. Environment probes run on every call, so
 * a newly installed/missing binary, a changed permission or an opened circuit
 * is reflected immediately (AC3.5).
 */
export function buildCapabilityCatalogue(input: CapabilityCatalogueInput): CapabilityCatalogue {
  const specs = input.registrySpecs ?? REGISTRY_TOOL_SPECS
  const specById = new Map(specs.map((spec) => [spec.id, spec]))
  const mcpSet = new Set(input.mcpTools ?? [])
  const enabledSet = new Set(input.enabledTools ?? input.registeredTools)
  const ids = [...new Set(input.registeredTools.map((id) => id.trim()).filter(Boolean))].sort()
  const availabilityReason = input.availabilityReason ?? checkNativeAvailability
  const installationReason = input.installationReason ?? checkNativeInstallation
  const health = input.health ?? defaultHealth
  const caseInsensitivePatterns = (input.platform ?? process.platform) === "win32"

  const tools = ids.map((tool) => {
    const spec = specById.get(tool)
    const source: CapabilitySource = spec
      ? "registry"
      : BUILTIN_SET.has(tool)
        ? "builtin"
        : mcpSet.has(tool)
          ? "mcp"
          : "custom"
    return buildEntry({
      tool,
      role: input.role,
      rules: input.rules,
      enabled: enabledSet.has(tool),
      source,
      spec,
      availabilityReason,
      installationReason,
      health,
      caseInsensitivePatterns,
    })
  })

  return {
    role: input.role,
    source: "runtime",
    authorization: { grants_execution: false },
    summary: summarize(input.role, tools),
    tools,
  }
}

/** Look up one tool; unknown names return an explicit not_registered entry. */
export function capabilityForTool(catalogue: CapabilityCatalogue, tool: string): ToolCapability {
  const wanted = tool.trim()
  return catalogue.tools.find((entry) => entry.tool === wanted) ?? unknownCapability(catalogue.role, wanted)
}

export function filterCapabilities(
  catalogue: CapabilityCatalogue,
  state?: string,
  limit = 100,
): ToolCapability[] {
  const wanted = (state ?? "all").trim() || "all"
  const filtered = wanted === "all" ? catalogue.tools : catalogue.tools.filter((entry) => entry.state === wanted)
  const cap = Math.min(200, Math.max(1, Math.floor(Number.isFinite(limit) ? limit : 100)))
  return filtered.slice(0, cap)
}

/** Nearest registered names for an unknown tool query; never invents tools. */
export function suggestRegisteredTools(catalogue: CapabilityCatalogue, tool: string, limit = 5): string[] {
  const wanted = tool.trim().toLowerCase()
  if (!wanted) return []
  const scored = catalogue.tools
    .map((entry) => {
      const id = entry.tool.toLowerCase()
      let score = 0
      if (id === wanted) score = 100
      else if (id.startsWith(wanted) || wanted.startsWith(id)) score = 60
      else if (id.includes(wanted) || wanted.includes(id)) score = 30
      else {
        let prefix = 0
        while (prefix < id.length && prefix < wanted.length && id[prefix] === wanted[prefix]) prefix++
        if (prefix >= 3) score = prefix
      }
      return { id: entry.tool, score }
    })
    .filter((item) => item.score > 0)
    .sort((a, b) => b.score - a.score || a.id.localeCompare(b.id))
  return scored.slice(0, Math.max(1, limit)).map((item) => item.id)
}

function listWithReasons(
  catalogue: CapabilityCatalogue,
  state: CapabilityState,
  limit: number,
): string {
  const entries = catalogue.tools.filter((entry) => entry.state === state)
  if (entries.length === 0) return "none"
  const shown = entries.slice(0, limit).map((entry) => {
    const detail =
      entry.availability_reason ||
      entry.installation_reason ||
      entry.permission_reason ||
      entry.enabled_reason ||
      entry.temporary_reason ||
      entry.reason
    return detail ? `${entry.tool} (${detail})` : entry.tool
  })
  const extra = entries.length > limit ? `; ... and ${entries.length - limit} more` : ""
  return shown.join("; ") + extra
}

function listRestricted(catalogue: CapabilityCatalogue, limit: number): string {
  const entries = catalogue.tools.filter((entry) => entry.state === "restricted")
  if (entries.length === 0) return "none"
  const shown = entries
    .slice(0, limit)
    .map((entry) => `${entry.tool} (rules in order, last matching rule wins: ${describeRules(entry.patterns)})`)
  const extra = entries.length > limit ? `; ... and ${entries.length - limit} more` : ""
  return shown.join("; ") + extra
}

/**
 * Compact runtime capability block injected into Argus agent system prompts.
 * The block states only facts derived from the catalogue and instructs the
 * model not to claim capabilities outside it (AC3.6).
 */
export function renderCapabilityContext(catalogue: CapabilityCatalogue, maxChars = 4000): string {
  const s = catalogue.summary
  const names = (list: string[]) => (list.length > 0 ? list.join(", ") : "none")
  const lines = [
    `<capability_surface role="${catalogue.role}" source="runtime">`,
    "Capabilities below are derived live from the tool registry, this role's effective permissions (including inherited parent restrictions) and local environment probes. A tool is executable only when it is registered, enabled, permitted, installed and not temporarily unavailable. Do not claim a tool, installation or permission that is not listed here; call argus-capabilities (action=\"inspect\", tool=\"<name>\") for exact status and reasons, or action=\"list\" for the full catalogue.",
    `Executable now (${s.counts.executable}): ${names(s.executable)}`,
    `Requires approval (${s.counts.requires_approval}): ${names(s.requires_approval)}`,
    `Restricted to patterns (${s.counts.restricted}): ${listRestricted(catalogue, 8)}`,
    `Permission denied (${s.counts.denied}): ${names(s.denied)}`,
    `Unavailable in this environment (${s.counts.unavailable}): ${listWithReasons(catalogue, "unavailable", 12)}`,
    `Temporarily unavailable (${s.counts.temporarily_unavailable}): ${listWithReasons(catalogue, "temporarily_unavailable", 8)}`,
    `Disabled for this runtime (${s.counts.disabled}): ${names(s.disabled)}`,
    "</capability_surface>",
  ]
  const text = lines.join("\n")
  if (text.length <= maxChars) return text
  const suffix = '\n... capability summary truncated; call argus-capabilities for the complete runtime data.\n</capability_surface>'
  return text.slice(0, Math.max(0, maxChars - suffix.length)) + suffix
}
