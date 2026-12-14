/**
 * TargetValidator — Hard technical guardrails for target scope enforcement.
 *
 * Provides three layers of protection before any assessment or tool execution:
 *   1. Scope validation against configured allowed/blocked targets
 *   2. DNS reachability check for the target host
 *   3. allowed_git_hosts enforcement for git-related tools
 *
 * Configuration is read from argus.config.yaml's security.scope section.
 * The validator is fail-open when no scope is configured (backward compatible)
 * and fail-closed when scope IS configured but validation errors occur.
 *
 * This is the TS/TUI-side equivalent of the Python workers' ScopeValidator.
 * The Python side already has comprehensive scope validation in the orchestrator
 * and agent runtimes — this fills the gap for the TS-side execution path
 * (workflow-runner.ts, assess command, TUI /assess).
 */

import { existsSync, readFileSync } from "fs"
import { parse as YAML } from "yaml"
import { resolve } from "dns/promises"
import { isIP } from "net"
import { projectConfigPath, userConfigPath } from "../config/paths"
import { cidrMatches } from "./ip-cidr"

/* ── Types ─────────────────────────────────────────────────────────── */

/**
 * Default curated list of allowed git hosts.
 * Matches the Python-side GitSSRFConfig.host_allowlist.
 */
const DEFAULT_GIT_HOSTS: readonly string[] = [
  "bitbucket.org",
  "gist.github.com",
  "git.kernel.org",
  "git.savannah.gnu.org",
  "git.savannah.nongnu.org",
  "git.sr.ht",
  "github.com",
  "gitlab.com",
  "gitlab.archlinux.org",
  "gitlab.freedesktop.org",
  "gitlab.gnome.org",
  "gitlab.kitware.com",
  "gitlab.xfce.org",
]

export interface GitHostPolicy {
  policy: "allowlist" | "allow_all"
  allowedHosts?: string[]
}

export type ScopeConfigurationState = "unconfigured" | "configured" | "fail_closed"

export interface ScopeConfig {
  /**
   * Enforcement mode.
   *   "warn"      — evaluate scope but only report violations (default)
   *   "allowlist" — only targets matching allowed_targets may run
   *   "open"      — no allowlist enforcement
   *
   * Autonomous runs (ARGUS_AUTONOMOUS=1) must use "allowlist" — see
   * validateAutonomousScopeMode() in workflow-runner.ts.
   */
  mode?: string
  /** Glob patterns for targets that ARE allowed (e.g. ["*.example.com"]) */
  allowed_targets?: string[]
  /** Glob patterns for targets that are NEVER allowed (e.g. ["*.internal.corp"]) */
  blocked_targets?: string[]
  /** If true, requires user confirmation before running assessment on a new target */
  require_confirmation?: boolean
  /**
   * ISO-8601 authorization expiry for the browser scope. Empty means no
   * expiry was configured. A present value must be a valid timestamp with a
   * timezone; the managed browser refuses an unparseable or past window.
   */
  expires_at?: string
  /**
   * Resolver provenance. An empty allowlist is safe only when this lifecycle is
   * understood: unconfigured retains legacy compatibility, configured follows
   * mode (including an intentionally empty allowlist), fail_closed denies all.
   */
  configuration_state?: ScopeConfigurationState
}

export interface SecurityConfig {
  allowed_git_hosts: string[]
  scope?: ScopeConfig
  /**
   * Git host policy — controls which git hosts are allowed for repo scanning.
   *   "allowlist": only hosts in the curated default list + allowed_git_hosts
   *   "allow_all": all hosts allowed (dangerous — use with caution)
   *
   * NOTE: Dual enforcement — this is the TS/TUI-side policy. The Python workers
   * enforce the same policy at runtime via GitSSRFConfig.from_config() in
   * config/constants.py. Both sides must be kept in sync.
   */
  git_host_policy?: GitHostPolicy
}

export interface ValidationResult {
  valid: boolean
  reason?: string
  /** Human-readable message explaining the result */
  message: string
  /** If true, DNS resolution succeeded */
  dnsReachable?: boolean
}

/**
 * Check whether a git host is allowed by the configured policy.
 * When policy is "allow_all", all hosts pass.
 * When policy is "allowlist", the host must match the merged
 * default + configured allowlist (exact match or subdomain match).
 */
export function isGitHostAllowed(host: string, config?: GitHostPolicy): boolean {
  if (!config || config.policy === "allow_all") return true

  const allowlist = [...DEFAULT_GIT_HOSTS, ...(config.allowedHosts ?? [])]
  return allowlist.some(allowed =>
    host === allowed || host.endsWith("." + allowed)
  )
}

/* ── Defaults ──────────────────────────────────────────────────────── */

const DEFAULT_CONFIG: SecurityConfig = {
  allowed_git_hosts: [],
  scope: {
    mode: "warn",
    allowed_targets: [],
    blocked_targets: [],
    require_confirmation: false,
  },
}

/**
 * Environment overrides for scope configuration.
 *
 * These exist so an authorized run can be scoped without editing the committed
 * `argus.config.yaml` (which must stay safe by default), and so `doctor` and the
 * autonomous-mode guard read the same values the enforcer uses.
 */
export const SCOPE_MODE_ENV_VAR = "ARGUS_SCOPE_MODE"
export const ALLOWED_TARGETS_ENV_VAR = "ARGUS_ALLOWED_TARGETS"
export const BLOCKED_TARGETS_ENV_VAR = "ARGUS_BLOCKED_TARGETS"
export const SCOPE_EXPIRES_AT_ENV_VAR = "ARGUS_SCOPE_EXPIRES_AT"
/**
 * Git-host policy forwarded to the Python worker. The worker reads its own
 * argus_config.yaml, which the TS config never writes, so without this
 * contract a policy set here would only ever reach the TS validator.
 * GitSSRFConfig.from_config() reads these with precedence over its YAML.
 */
export const GIT_HOST_POLICY_ENV_VAR = "ARGUS_GIT_HOST_POLICY"
export const ALLOWED_GIT_HOSTS_ENV_VAR = "ARGUS_ALLOWED_GIT_HOSTS"

function envAllowedTargets(): string[] | undefined {
  const raw = process.env[ALLOWED_TARGETS_ENV_VAR]?.trim()
  if (!raw) return undefined
  return raw
    .split(/[\s,]+/)
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0)
}

function envBlockedTargets(): string[] | undefined {
  const raw = process.env[BLOCKED_TARGETS_ENV_VAR]?.trim()
  if (!raw) return undefined
  return raw
    .split(/[\s,]+/)
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0)
}

/* ── Target Validator ──────────────────────────────────────────────── */

export class TargetValidator {
  private config: SecurityConfig
  private loaded = false
  private configurationState: ScopeConfigurationState = "unconfigured"
  /** True when the caller injected a config: it is not re-read from disk. */
  private explicit = false

  constructor(config?: Partial<SecurityConfig>) {
    this.config = { ...DEFAULT_CONFIG, ...config }
    if (config) {
      this.loaded = true
      this.explicit = true
      this.configurationState = config.scope?.configuration_state ?? "configured"
      if (this.configurationState === "unconfigured") this.configurationState = "configured"
      this.config.scope = { ...DEFAULT_CONFIG.scope, ...config.scope, configuration_state: this.configurationState }
    }
  }

  /** Current resolution lifecycle, exposed for enforcement and diagnostics. */
  get scopeConfigurationState(): ScopeConfigurationState {
    this.load()
    return this.configurationState
  }

  /**
   * Forget the loaded configuration so the next load() re-reads it.
   * An explicitly constructed validator keeps its injected config.
   */
  invalidate(): void {
    if (this.explicit) return
    this.loaded = false
    this.configurationState = "unconfigured"
  }

  /**
   * Load scope/security configuration with the documented precedence:
   * user config (~/.argus/config.yaml) → project config (argus.config.yaml)
   * → environment variables, highest last.
   *
   * Reads both the top-level `security.git_host_policy` and the
   * scope-level `security.scope.git_host_policy`. The scope-level
   * field takes precedence when present.
   *
   * A file that exists but is malformed resolves to fail-closed defaults:
   * allowing targets on a config we could not read would be the one failure
   * mode an enforcement layer must never have.
   *
   * NOTE: Dual enforcement — Python side enforces the same policy
   * via GitSSRFConfig.from_config() in config/constants.py.
   */
  load(): SecurityConfig {
    if (this.loaded) return this.config

    // Merge per field, lowest precedence first: a project file that sets only
    // `mode` must not reset the user file's allowed_targets to [].
    let merged: {
      mode?: string
      allowed_targets?: string[]
      blocked_targets?: string[]
      require_confirmation?: boolean
      expires_at?: string
      git_policy?: string
      git_hosts?: string[]
    } = {}
    // Once a file fails to load, the decision is fail-closed and stays that
    // way: a later valid file must not silently re-open scope.
    let failClosed = false
    let configured = false

    for (const configPath of [userConfigPath(), projectConfigPath()]) {
      if (!existsSync(configPath)) continue
      try {
        const parsed = YAML(readFileSync(configPath, "utf-8")) as {
          security?: Partial<SecurityConfig> & {
            scope?: {
              mode?: string
              allowed_targets?: string[]
              blocked_targets?: string[]
              require_confirmation?: boolean
              expires_at?: string
              git_host_policy?: string
              allowed_git_hosts?: string[]
            }
          }
        } | undefined

        const sec = parsed?.security
        if (!sec) continue
        configured = true
        // Scope-level policy wins over the top-level spelling within a file.
        const gitPolicy = sec.scope?.git_host_policy ?? ((sec as Record<string, unknown>).git_host_policy as string | undefined)
        const gitHosts = sec.scope?.allowed_git_hosts ?? sec.allowed_git_hosts
        // Only explicitly configured fields override what an earlier file set.
        merged = {
          ...merged,
          ...(sec.scope?.mode !== undefined ? { mode: sec.scope.mode } : {}),
          ...(sec.scope?.allowed_targets !== undefined ? { allowed_targets: sec.scope.allowed_targets } : {}),
          ...(sec.scope?.blocked_targets !== undefined ? { blocked_targets: sec.scope.blocked_targets } : {}),
          ...(sec.scope?.require_confirmation !== undefined
            ? { require_confirmation: sec.scope.require_confirmation }
            : {}),
          ...(sec.scope?.expires_at !== undefined ? { expires_at: String(sec.scope.expires_at) } : {}),
          ...(gitPolicy !== undefined ? { git_policy: gitPolicy } : {}),
          ...(gitHosts !== undefined ? { git_hosts: gitHosts } : {}),
        }
      } catch (err) {
        console.warn(`[TargetValidator] ${configPath} is unreadable or invalid — failing closed: ${(err as Error).message}`)
        failClosed = true
      }
    }

    this.configurationState = failClosed ? "fail_closed" : configured ? "configured" : "unconfigured"
    if (failClosed) {
      this.config = {
        allowed_git_hosts: [],
        scope: {
          mode: "allowlist",
          allowed_targets: [],
          blocked_targets: [],
          require_confirmation: true,
          configuration_state: "fail_closed",
        },
        git_host_policy: { policy: "allowlist", allowedHosts: [] },
      }
    } else {
      this.config = {
        allowed_git_hosts: merged.git_hosts ?? [],
        scope: {
          mode: merged.mode ?? "warn",
          allowed_targets: merged.allowed_targets ?? [],
          blocked_targets: merged.blocked_targets ?? [],
          require_confirmation: merged.require_confirmation ?? false,
          expires_at: merged.expires_at ?? "",
          configuration_state: this.configurationState,
        },
        git_host_policy: {
          policy: merged.git_policy === "allow_all" ? "allow_all" : "allowlist",
          allowedHosts: merged.git_hosts ?? [],
        },
      }
    }

    // Environment overrides win over valid files and apply even when no config
    // file exists. They deliberately do not reopen a malformed-file decision:
    // a broken on-disk security config is an operator-visible failure, not a
    // signal that process environment should silently replace it.
    const envMode = process.env[SCOPE_MODE_ENV_VAR]?.trim()
    const envTargets = envAllowedTargets()
    const envBlocked = envBlockedTargets()
    const envExpires = process.env[SCOPE_EXPIRES_AT_ENV_VAR]?.trim()
    if (
      !failClosed &&
      (envMode || envTargets !== undefined || envBlocked !== undefined || envExpires !== undefined)
    ) {
      this.configurationState = "configured"
      if (this.config.scope) this.config.scope.configuration_state = this.configurationState
      this.config = {
        ...this.config,
        scope: {
          ...this.config.scope,
          ...(envMode ? { mode: envMode } : {}),
          ...(envTargets !== undefined ? { allowed_targets: envTargets } : {}),
          ...(envBlocked !== undefined ? { blocked_targets: envBlocked } : {}),
          ...(envExpires !== undefined ? { expires_at: envExpires } : {}),
        },
      }
    }

    this.loaded = true
    return this.config
  }

  /**
   * The operator's authorization decision for a target, with no network I/O.
   *
   * This is the single authorization rule: `validateTarget()` adds only a DNS
   * reachability note on top of it, and other layers (the browser scope
   * resolver) call it instead of re-deriving which modes and lists permit a
   * target. A target allowed here must be allowed everywhere; a target denied
   * here must never be admitted by a caller adding its own entries.
   */
  authorizeTarget(target: string): ValidationResult {
    this.load()

    // Reject overly long targets (ReDoS protection, memory protection)
    const MAX_TARGET_LENGTH = 2048
    if (target.length > MAX_TARGET_LENGTH) {
      return {
        valid: false,
        reason: "target_too_long",
        message: `Target URL exceeds maximum length of ${MAX_TARGET_LENGTH} characters.`,
      }
    }

    // Validate URL scheme
    const allowedSchemes = ["http://", "https://", "ftp://"]
    const hasValidScheme = allowedSchemes.some((scheme) => target.toLowerCase().startsWith(scheme))
    if (!hasValidScheme) {
      return {
        valid: false,
        reason: "invalid_scheme",
        message: `Target must start with http://, https://, or ftp:// — received "${target}"`,
      }
    }

    const { scope } = this.config
    const state = scope?.configuration_state ?? this.configurationState

    // A malformed on-disk security configuration is a hard deny, independent
    // of the (empty) allowlist shape. Environment overrides are not applied
    // to this state in load(), so they cannot reopen it here either.
    if (state === "fail_closed") {
      return {
        valid: false,
        reason: "configuration_fail_closed",
        message:
          `Target validation denied for "${target}" because an Argus security configuration file could not be read or parsed. ` +
          `Fix the YAML/configuration error and rerun; environment scope overrides do not reopen a malformed configuration.`,
      }
    }

    // 1. Blocked targets check (always enforced)
    if (scope?.blocked_targets && scope.blocked_targets.length > 0) {
      for (const pattern of scope.blocked_targets) {
        if (this.matchesTargetOrHost(target, pattern)) {
          return {
            valid: false,
            reason: "blocked_target",
            message: `Target "${target}" matches blocked pattern "${pattern}". Remove it from security.scope.blocked_targets in argus.config.yaml to proceed.`,
          }
        }
      }
    }

    // 2. Allowed targets check. Empty means different things by lifecycle:
    // - unconfigured: legacy fail-open compatibility
    // - configured + allowlist: intentionally empty, deny all
    // - configured + warn/open: no allowlist restriction
    if (scope?.mode === "allowlist" && state === "configured") {
      const allowed = scope.allowed_targets ?? []
      const isAllowed = allowed.some((pattern) => this.matchesTargetOrHost(target, pattern))
      if (!isAllowed) {
        return {
          valid: false,
          reason: "not_in_allowed_targets",
          message:
            allowed.length > 0
              ? `Target "${target}" is not in the allowed targets list. Add a matching pattern to security.scope.allowed_targets in argus.config.yaml or remove it to allow all targets.`
              : `Target "${target}" was denied because scope.mode is allowlist with an intentionally empty allowed_targets list. Add an authorized target pattern or change the mode explicitly.`,
        }
      }
    } else if (scope?.allowed_targets && scope.allowed_targets.length > 0) {
      // Preserve the existing non-empty-list denial in warn/open modes; this
      // remains an enforcement mismatch between modes, but changing it is
      // outside this fix and existing behavior documents it as configured.
      // In practice allowlist mode is handled above; warn/open with a list
      // historically still rejects non-matches in validateTarget.
      const isAllowed = scope.allowed_targets.some((pattern) =>
        this.matchesTargetOrHost(target, pattern),
      )
      if (!isAllowed) {
        return {
          valid: false,
          reason: "not_in_allowed_targets",
          message: `Target "${target}" is not in the allowed targets list. Add a matching pattern to security.scope.allowed_targets in argus.config.yaml or remove it to allow all targets.`,
        }
      }
    }

    return { valid: true, message: "" }
  }

  /**
   * Validate a target before assessment execution.
   * Checks: blocked list → allowed list → DNS reachability
   */
  async validateTarget(target: string): Promise<ValidationResult> {
    const authorization = this.authorizeTarget(target)
    if (!authorization.valid) return authorization

    // DNS reachability check (informational — does not block)
    const hostname = this.extractHostname(target)
    const literal = hostname.startsWith("[") && hostname.endsWith("]")
      ? hostname.slice(1, -1)
      : hostname
    let dnsReachable = false
    // A literal address has nothing to resolve, and dns.resolve() rejects
    // literals — which reported a perfectly reachable loopback target as
    // "DNS resolution failed" on every IP-scoped run.
    if (isIP(literal)) {
      dnsReachable = true
    } else {
      try {
        await resolve(literal)
        dnsReachable = true
      } catch {
        dnsReachable = false
      }
    }

    return {
      valid: true,
      dnsReachable,
      message: dnsReachable
        ? `Target "${target}" resolved to IP via DNS`
        : `Target "${target}" — DNS resolution failed for "${hostname}". Target may be unreachable or the hostname may be invalid.`,
    }
  }

  /**
   * Check if a git host is allowed under the configured policy.
   *
   * Uses the GitHostPolicy-based isGitHostAllowed() function which respects
   * both the curated default allowlist and the configured policy mode.
   *
   * When policy is "allow_all", all hosts pass.
   * When policy is "allowlist", the host must be in the merged default + configured list.
   *
   * NOTE: Dual enforcement — Python workers enforce the same policy at runtime
   * via GitSSRFConfig.from_config() in config/constants.py. The curated default
   * list is replicated in DEFAULT_GIT_HOSTS above and must stay in sync with
   * the Python-side default (constants.py GitSSRFConfig.host_allowlist).
   */
  isGitHostAllowed(hostname: string): boolean {
    this.load()
    return isGitHostAllowed(hostname, this.config.git_host_policy)
  }

  /**
   * Check if scope has allowed_targets configured (scope enforcement is active).
   */
  hasScopeEnforcement(): boolean {
    this.load()
    const { scope } = this.config
    return (
      this.configurationState === "fail_closed" ||
      (this.configurationState === "configured" && scope?.mode === "allowlist") ||
      (!!scope?.allowed_targets && scope.allowed_targets.length > 0) ||
      (!!scope?.blocked_targets && scope.blocked_targets.length > 0)
    )
  }

  /**
   * Check if user confirmation is required for this target.
   * Returns true when:
   *   - require_confirmation is true in scope config, AND
   *   - scope enforcement IS configured (allowed_targets list is non-empty or blocked list is non-empty)
   *   - the target is NOT in the allowed list (would already be approved)
   */
  requiresConfirmation(target: string): boolean {
    this.load()
    if (this.configurationState === "fail_closed") return false
    const { scope } = this.config
    if (!scope?.require_confirmation) return false
    if (!this.hasScopeEnforcement()) return false

    // If target is explicitly in allowed list, no confirmation needed
    if (scope.allowed_targets && scope.allowed_targets.length > 0) {
      return !scope.allowed_targets.some((pattern) => this.matchesTargetOrHost(target, pattern))
    }

    return false
  }

  /**
   * True when the operator explicitly authorized this target via the
   * allowlist (non-empty list containing a matching pattern). Used to carry
   * scope intent to layers that cannot read it (the Python SSRF guard).
   */
  isScopeAuthorized(target: string): boolean {
    this.load()
    const allowed = this.config.scope?.allowed_targets ?? []
    return allowed.length > 0 && allowed.some((pattern) => this.matchesTargetOrHost(target, pattern))
  }

  /* ── Helpers ─────────────────────────────────────────────────────── */

  /**
   * Match a configured pattern against both the raw target and its hostname.
   *
   * Patterns are documented as "Glob patterns: *.example.com, example.*, *
   * (all), or exact hostnames" (argus.config.yaml), so the hostname form must
   * work: `example.com` has to match `https://example.com/path`. The Python
   * workers match on hostname, and the two enforcement layers must agree —
   * otherwise a scope the operator declared is silently never satisfied.
   */
  private matchesTargetOrHost(target: string, pattern: string): boolean {
    if (this.matchesGlob(target, pattern)) return true
    const hostname = this.extractHostname(target)
    if (this.matchesGlob(hostname, pattern)) return true
    // CIDR entries are address ranges, not globs: a bare IPv4 literal is
    // normalized to /32 by the TUI, and the workers match these with
    // `_match_cidr`. Without this a CIDR grant could never be satisfied.
    if (cidrMatches(pattern, hostname)) return true
    // A port-scoped host grant (`app.example:443`) is a distinct permission
    // kind in the workers' authority. Matching it against the host alone could
    // never satisfy it, and matching it against the whole URL could never
    // match either, so compare it with the target's host:port explicitly
    // (including a scheme's default port).
    const hostPort = this.extractHostPort(target)
    return hostPort !== null && this.matchesGlob(hostPort, pattern)
  }

  /** The target's lowercase `host:port`, with the scheme's default port. */
  private extractHostPort(target: string): string | null {
    const scheme = /^([a-z][a-z0-9+.-]*):\/\//i.exec(target)?.[1]?.toLowerCase()
    const authority = target
      .replace(/^[a-z][a-z0-9+.-]*:\/\//i, "")
      .split(/[/?#]/, 1)[0]
    if (!authority) return null
    const bracketed = /^\[([^\]]+)\](?::(\d+))?$/.exec(authority)
    if (bracketed) {
      const port = bracketed[2] ? Number(bracketed[2]) : scheme === "https" ? 443 : 80
      return `[${bracketed[1].toLowerCase()}]:${port}`
    }
    const [rawHost, rawPort] = authority.split(":")
    if (!rawHost) return null
    const port = rawPort && /^\d+$/.test(rawPort) ? Number(rawPort) : scheme === "https" ? 443 : 80
    return `${rawHost.replace(/\.$/, "").toLowerCase()}:${port}`
  }

  private extractHostname(target: string): string {
    // Strip the scheme, then read the authority before any path/query/fragment.
    const authority = target
      .replace(/^[a-z][a-z0-9+.-]*:\/\//i, "")
      .split(/[/?#]/, 1)[0]
    // A bracketed IPv6 literal keeps its brackets; splitting on ":" would
    // truncate it to "[".
    if (authority.startsWith("[")) {
      const end = authority.indexOf("]")
      if (end !== -1) return authority.slice(0, end + 1).toLowerCase()
    }
    return authority.split(":")[0].replace(/\.$/, "").toLowerCase()
  }

  /**
   * Simple glob matching supporting:
   *   - *.example.com — matches any subdomain of example.com (one level)
   *   - example.com — exact match
   *   - * — matches everything
   * No shell expansion — safe for untrusted patterns.
   */
  private matchesGlob(target: string, pattern: string): boolean {
    const targetLower = target.toLowerCase()
    const patternLower = pattern.toLowerCase()

    // Wildcard: matches everything
    if (patternLower === "*") return true

    // Wildcard prefix: *.example.com
    if (patternLower.startsWith("*.")) {
      const suffix = patternLower.slice(1) // ".example.com"
      return targetLower.endsWith(suffix) && targetLower.length > suffix.length
    }

    // Wildcard suffix: example.* (match any TLD)
    if (patternLower.endsWith(".*")) {
      const prefix = patternLower.slice(0, -2) // "example"
      return targetLower.startsWith(prefix) && targetLower.length > prefix.length + 1
    }

    // Exact match
    return targetLower === patternLower
  }
}

/**
 * True when `target` resolves to this machine or a private network address.
 * Such targets trip the Python workers' SSRF guard (`web_scanner.py`), which
 * is default-deny and knows nothing of the operator's scope decision — so the
 * runner must carry explicit intent for them (see `workerEnvForTarget`).
 */
export function isInternalTarget(target: string): boolean {
  const host = target.replace(/^https?:\/\//, "").replace(/^ftp:\/\//, "").split("/")[0].split(":")[0].toLowerCase()
  if (host === "localhost" || host === "::1") return true
  const v4 = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/)
  if (!v4) return false
  const [a, b] = [Number(v4[1]), Number(v4[2])]
  return a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)
}

/**
 * Worker environment carrying the operator's scope decision to the Python
 * side. The SSRF guard stays default-deny: the allow flag is set ONLY when
 * the target is internal AND scope-authorized (explicitly allowlisted),
 * never for arbitrary external targets. Returns {} when no flag is needed.
 */
export function workerEnvForTarget(validator: TargetValidator, target: string): Record<string, string> {
  if (!isInternalTarget(target)) return {}
  if (!validator.isScopeAuthorized(target)) return {}
  return { ARGUS_ALLOW_INTERNAL_TARGETS: "1" }
}

/** Singleton instance for app-wide use */
let _instance: TargetValidator | null = null

export function getTargetValidator(): TargetValidator {
  if (!_instance) {
    _instance = new TargetValidator()
  }
  return _instance
}

export function resetTargetValidator(): void {
  _instance = null
}

/**
 * Drop the cached security configuration so the next load() re-reads the
 * files and environment. Called after the /config overlay saves a setting:
 * without it, an assessment started later in the same process keeps using
 * the scope it loaded at startup.
 */
export function refreshTargetValidator(): void {
  _instance?.invalidate()
}

/**
 * The configured allowlist as the worker's own scope variables.
 *
 * The worker validates every tool target against `authorized_scope` loaded from
 * its engagement table. An engagement created by this CLI lives in the TS
 * SQLite store, so the worker finds no row, and its documented fallback is the
 * operator's declared allowlist (ARGUS_SCOPE_MODE + ARGUS_ALLOWED_TARGETS).
 * Without these variables every tool call is rejected with "no
 * authorized_scope configured" even though the run is correctly scoped.
 *
 * Only an actual allowlist is forwarded: leaving the variables unset keeps the
 * worker's fail-closed default for an unconfigured environment.
 */
export function scopeEnvironment(target?: string): Record<string, string> {
  const validator = getTargetValidator()
  const loaded = validator.load()
  const { scope } = loaded
  if (!scope?.mode) return {}
  const failClosed = validator.scopeConfigurationState === "fail_closed"
  const mode = failClosed ? "allowlist" : scope.mode
  const allowed = failClosed ? [] : (scope.allowed_targets ?? [])
  const blocked = failClosed ? [] : (scope.blocked_targets ?? [])
  // Forward the configured mode in every mode, not just allowlist: the
  // worker's tool-level guards run in a subprocess with no access to this
  // config, and default to fail-closed allowlist. Forwarding only allowlist
  // let a run the runner authorized under warn/open be denied tool-by-tool
  // (web_scanner M-25) — the two enforcement layers must agree.
  const env: Record<string, string> = { [SCOPE_MODE_ENV_VAR]: mode }
  if (allowed.length > 0) env[ALLOWED_TARGETS_ENV_VAR] = allowed.join(",")
  else if (mode === "allowlist") {
    // An empty join would read as "unset" downstream; a single space preserves
    // "configured but empty" so an empty allowlist still fails closed.
    env[ALLOWED_TARGETS_ENV_VAR] = " "
  }
  if (blocked.length > 0) env[BLOCKED_TARGETS_ENV_VAR] = blocked.join(",")
  // Carry the git-host policy to the worker's own SSRF guard so both
  // enforcement layers decide from the same values (it cannot read this file).
  const gitPolicy = loaded.git_host_policy
  if (gitPolicy) {
    env[GIT_HOST_POLICY_ENV_VAR] = failClosed ? "allowlist" : gitPolicy.policy
    const hosts = failClosed ? [] : (gitPolicy.allowedHosts ?? [])
    // Always present, including empty, so Python treats this as an explicit
    // TypeScript policy and cannot fall back to its separate YAML hosts.
    env[ALLOWED_GIT_HOSTS_ENV_VAR] = hosts.join(",")
  }
  // The SSRF guard is default-deny and cannot read the scope decision: for
  // an internal target the operator explicitly allowlisted, carry that intent
  // so a correctly scoped run is not refused tool-by-tool. External targets
  // never receive this flag.
  if (target && isInternalTarget(target) && getTargetValidator().isScopeAuthorized(target)) {
    env["ARGUS_ALLOW_INTERNAL_TARGETS"] = "1"
  }
  return env
}
