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
  /** True when the caller injected a config: it is not re-read from disk. */
  private explicit = false

  constructor(config?: Partial<SecurityConfig>) {
    this.config = { ...DEFAULT_CONFIG, ...config }
    if (config) {
      this.loaded = true
      this.explicit = true
    }
  }

  /**
   * Forget the loaded configuration so the next load() re-reads it.
   * An explicitly constructed validator keeps its injected config.
   */
  invalidate(): void {
    if (this.explicit) return
    this.loaded = false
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
      git_policy?: string
      git_hosts?: string[]
    } = {}
    // Once a file fails to load, the decision is fail-closed and stays that
    // way: a later valid file must not silently re-open scope.
    let failClosed = false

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
              git_host_policy?: string
              allowed_git_hosts?: string[]
            }
          }
        } | undefined

        const sec = parsed?.security
        if (!sec) continue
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
          ...(gitPolicy !== undefined ? { git_policy: gitPolicy } : {}),
          ...(gitHosts !== undefined ? { git_hosts: gitHosts } : {}),
        }
      } catch (err) {
        console.warn(`[TargetValidator] ${configPath} is unreadable or invalid — failing closed: ${(err as Error).message}`)
        failClosed = true
      }
    }

    if (failClosed) {
      this.config = {
        allowed_git_hosts: [],
        scope: { mode: "allowlist", allowed_targets: [], blocked_targets: [], require_confirmation: true },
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
        },
        git_host_policy: {
          policy: merged.git_policy === "allow_all" ? "allow_all" : "allowlist",
          allowedHosts: merged.git_hosts ?? [],
        },
      }
    }

    // Environment overrides win over the file, and apply even when no config
    // file exists at all.
    const envMode = process.env[SCOPE_MODE_ENV_VAR]?.trim()
    const envTargets = envAllowedTargets()
    const envBlocked = envBlockedTargets()
    if (envMode || envTargets !== undefined || envBlocked !== undefined) {
      this.config = {
        ...this.config,
        scope: {
          ...this.config.scope,
          ...(envMode ? { mode: envMode } : {}),
          ...(envTargets !== undefined ? { allowed_targets: envTargets } : {}),
          ...(envBlocked !== undefined ? { blocked_targets: envBlocked } : {}),
        },
      }
    }

    this.loaded = true
    return this.config
  }

  /**
   * Validate a target before assessment execution.
   * Checks: blocked list → allowed list → DNS reachability
   */
  async validateTarget(target: string): Promise<ValidationResult> {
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

    // 2. Allowed targets check (only enforced when configured)
    if (scope?.allowed_targets && scope.allowed_targets.length > 0) {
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

    // 3. DNS reachability check (informational — does not block)
    const hostname = this.extractHostname(target)
    let dnsReachable = false
    // A literal address has nothing to resolve, and dns.resolve() rejects
    // literals — which reported a perfectly reachable loopback target as
    // "DNS resolution failed" on every IP-scoped run.
    if (isIP(hostname)) {
      dnsReachable = true
    } else {
      try {
        await resolve(hostname)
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
    return this.matchesGlob(this.extractHostname(target), pattern)
  }

  private extractHostname(target: string): string {
    // Strip protocol
    let hostname = target.replace(/^https?:\/\//, "").replace(/^ftp:\/\//, "")
    // Strip path/port
    hostname = hostname.split("/")[0].split(":")[0]
    return hostname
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
  const { scope } = getTargetValidator().load()
  if (!scope?.mode) return {}
  const mode = scope.mode
  const allowed = scope.allowed_targets ?? []
  const blocked = scope.blocked_targets ?? []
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
  const gitPolicy = getTargetValidator().load().git_host_policy
  if (gitPolicy) {
    env[GIT_HOST_POLICY_ENV_VAR] = gitPolicy.policy
    const hosts = gitPolicy.allowedHosts ?? []
    // Always set, even when empty: an allowlist policy with no extra hosts is
    // "curated defaults only", which differs from "no policy forwarded".
    if (hosts.length > 0) env[ALLOWED_GIT_HOSTS_ENV_VAR] = hosts.join(",")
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
