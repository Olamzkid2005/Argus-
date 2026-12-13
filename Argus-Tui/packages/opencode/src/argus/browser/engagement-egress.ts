/**
 * Production browser sessions: authoritative scope, confined launch, cleanup.
 *
 * Both real browser entry points (the `verify` command and the workflow
 * runner's finding verification) go through this module. It answers the two
 * questions those paths must not answer themselves:
 *
 *   1. *What is this run authorized to reach?*  The engagement record supplies
 *      the target; the operator's configured scope (`TargetValidator`, which
 *      also honours ARGUS_SCOPE_MODE / ARGUS_ALLOWED_TARGETS) supplies the
 *      allowlist. A model-generated list is never accepted as authority.
 *   2. *Is the browser confined while it does the work?*  The same resolved
 *      entries are handed to the egress supervisor and to the engine's request
 *      guard, so the two layers cannot disagree.
 *
 * The confined session is stopped in a `finally`, on every path. `stop()` is
 * idempotent in both layers, so a verifier that closed the browser early, a
 * thrown step, or a cancellation all end with no supervisor left behind.
 */

import { PlaywrightEngine } from "./engine"
import {
  BrowserEgressUnsupportedError,
  startBrowserEgress,
  type ConfinedBrowserSession,
} from "./egress-bridge"
import {
  originKey,
  parseOrigin,
  parseScopeRule,
  type ParsedOrigin,
} from "./scope-guard"
import { isIP } from "node:net"
import { resolveStrictEgress } from "./strict-mode"
import { getTargetValidator } from "../shared/target-validator"

export class BrowserEgressScopeError extends Error {
  constructor(message: string) {
    super(message)
    this.name = "BrowserEgressScopeError"
  }
}

export interface ResolvedBrowserScope {
  engagementId: string
  target: string
  /** The engagement target's normalized origin. */
  origin: string
  /** Always enforced for a browser session; a proxy is never a pass-through. */
  mode: "allowlist"
  /** Identical entries for the supervisor and the engine. */
  allowedTargets: string[]
  blockedTargets: string[]
  strict: boolean
  /**
   * Where the entry list came from. `operator-allowlist` passes the operator's
   * entries unchanged; `unconfigured-target` is the documented legacy
   * fail-open case, where the engagement target itself is the only statement
   * of intent and a target-derived host entry is added.
   */
  authorization: "operator-allowlist" | "unconfigured-target"
  /** Whether the run's target is the stored engagement target or a caller override. */
  targetSource: "engagement" | "override"
  /**
   * The operator entry that authorizes the opaque CONNECT tunnel, or "" for
   * the unconfigured/target-derived case. Never a synthetic grant.
   */
  tunnelGrant: string
}

export interface BrowserScopeOptions {
  /**
   * Trust source for `target`. A caller override is verification context, not
   * an operator permission; it is recorded so nothing downstream can present
   * it as one.
   */
  targetSource?: "engagement" | "override"
}

function dedupe(entries: string[]): string[] {
  const seen = new Set<string>()
  const result: string[] = []
  for (const entry of entries) {
    const text = entry.trim()
    if (!text || seen.has(text)) continue
    seen.add(text)
    result.push(text)
  }
  return result
}

/**
 * A port-scoped host entry for the engagement target.
 *
 * Browser traffic to an HTTPS origin arrives as an opaque CONNECT tunnel, and
 * the egress authority will not let a scheme-bound entry authorize a tunnel.
 * The engagement target is authoritative, so this entry states exactly what the
 * operator asked for: that host, that port, any scheme carried inside the
 * tunnel.
 */
export function hostEntryFor(origin: ParsedOrigin): string {
  const host = origin.host.includes(":") ? `[${origin.host}]` : origin.host
  return `${host}:${origin.port}`
}

function ipv4ToInt(address: string): number {
  return address
    .split(".")
    .reduce((value, part) => ((value << 8) + Number(part)) >>> 0, 0)
}

/** CIDR entries are scheme-agnostic in the workers' authority. */
function cidrMatches(entry: string, host: string): boolean {
  const slash = entry.lastIndexOf("/")
  if (slash === -1) return false
  const network = entry.slice(0, slash).trim()
  const bitsText = entry.slice(slash + 1).trim()
  if (!/^\d+$/.test(bitsText)) return false
  const bits = Number(bitsText)
  if (bits < 0 || bits > 32) return false
  if (isIP(network) !== 4 || isIP(host) !== 4) return false
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0
  return (ipv4ToInt(host) & mask) === (ipv4ToInt(network) & mask)
}

/**
 * Whether one operator entry can authorize an opaque CONNECT tunnel to
 * `host:port`.
 *
 * Only scheme-agnostic entries qualify: typed host entries (`host`,
 * `host:port`, `*.host`), explicit wildcard patterns and CIDR ranges. Origin
 * and path entries name one scheme (and one path), which a CONNECT tunnel
 * cannot promise, so they never qualify. This mirrors the workers'
 * `EgressAuthority._tunnel_eligible()` instead of broadening their grant.
 */
function tunnelEntryMatches(entry: string, host: string, port: number): boolean {
  const rule = parseScopeRule(entry)
  if (rule) {
    if (rule.kind === "host") {
      // ruleAuthorizes for a host rule ignores the scheme and compares host
      // (one-label wildcard included) and the stated port.
      return ruleAuthorizesHost(rule.host, rule.port, host, port)
    }
    if (rule.kind === "glob") {
      return rule.pattern.test(`${host}:${port}`) || rule.pattern.test(host)
    }
    return false
  }
  return cidrMatches(entry, host)
}

function ruleAuthorizesHost(
  ruleHost: string,
  rulePort: number | null,
  host: string,
  port: number,
): boolean {
  let hostMatches = ruleHost === host
  if (!hostMatches && ruleHost.startsWith("*.")) {
    const suffix = ruleHost.slice(1)
    if (host.endsWith(suffix)) {
      const label = host.slice(0, -suffix.length)
      hostMatches = label.length > 0 && !label.includes(".")
    }
  }
  if (!hostMatches) return false
  return rulePort === null || rulePort === port
}

/** The first operator entry that can authorize a CONNECT tunnel, or null. */
export function tunnelGrantFor(
  entries: string[],
  host: string,
  port: number,
): string | null {
  for (const entry of entries) {
    if (tunnelEntryMatches(entry, host, port)) return entry
  }
  return null
}

/**
 * Resolve the browser authorization for one engagement.
 *
 * Throws `BrowserEgressScopeError` when no authoritative scope can be
 * established. There is deliberately no "use the target only" fallback when the
 * operator's configuration is unreadable or deny-all: that would recreate the
 * unconfined behaviour this path exists to remove.
 */
export function resolveBrowserScope(
  engagementId: string,
  target: string,
  options?: BrowserScopeOptions,
): ResolvedBrowserScope {
  const id = (engagementId ?? "").trim()
  if (!id) {
    throw new BrowserEgressScopeError(
      "a confined browser session requires an engagement to bind to",
    )
  }
  const wanted = (target ?? "").trim()
  if (!wanted) {
    throw new BrowserEgressScopeError(
      "the engagement has no target, so there is no browser scope to authorize",
    )
  }

  let origin: ParsedOrigin
  try {
    origin = parseOrigin(wanted)
  } catch (error) {
    throw new BrowserEgressScopeError(
      `the engagement target is not an absolute http(s) URL: ${
        error instanceof Error ? error.message : String(error)
      }`,
    )
  }

  const validator = getTargetValidator()
  let config: ReturnType<typeof validator.load>
  try {
    config = validator.load()
  } catch (error) {
    throw new BrowserEgressScopeError(
      "the operator scope configuration could not be read: " +
        (error instanceof Error ? error.message : String(error)),
    )
  }

  if (validator.scopeConfigurationState === "fail_closed") {
    throw new BrowserEgressScopeError(
      "the operator scope configuration is broken; denying every browser target",
    )
  }

  // The operator's own authorization rule, shared with validateTarget(): a
  // blocked pattern always wins, an allowlist mode denies non-matches (an
  // intentionally empty list denies everything), and warn/open still honour a
  // configured non-empty allowlist. This runs *before* the target's host entry
  // is added below, so adding an entry can never authorize a target the
  // operator refused.
  const decision = validator.authorizeTarget(wanted)
  if (!decision.valid) {
    const detail = decision.message || decision.reason || "denied"
    if (decision.reason === "blocked_target") {
      throw new BrowserEgressScopeError(
        `the engagement target ${originKey(origin)} is blocked by the operator: ${detail}`,
      )
    }
    throw new BrowserEgressScopeError(
      `the engagement target ${originKey(origin)} is not authorized by the ` +
        `operator's allowlist: ${detail}`,
    )
  }

  const scope = config.scope
  const configured = dedupe(scope?.allowed_targets ?? [])
  const blocked = dedupe(scope?.blocked_targets ?? [])
  const targetSource = options?.targetSource ?? "engagement"

  const strict = resolveStrictEgress().enabled
  let allowedTargets: string[]
  let scopeAuthorization: ResolvedBrowserScope["authorization"]
  let tunnelGrant = ""

  if (configured.length > 0) {
    // The operator stated an allowlist. Pass it through unchanged: the
    // engagement target must not turn an origin (`https://host`) or path
    // (`https://host/safe`) permission into a host-wide tunnel grant.
    tunnelGrant = tunnelGrantFor(configured, origin.host, origin.port) ?? ""
    if (!tunnelGrant) {
      const required = hostEntryFor(origin)
      throw new BrowserEgressScopeError(
        `the engagement target ${originKey(origin)} is authorized by the ` +
          "operator's scope, but not in a form that can authorize an opaque " +
          "browser CONNECT tunnel. HTTPS through the confined proxy is a " +
          `tunnel to ${required} whose scheme and path are not visible to the ` +
          "proxy, so a scheme-bound origin or path grant cannot control it. " +
          `Add the scheme-agnostic grant "${required}" (or "${origin.host}") ` +
          "to the operator's allowed targets, or run without a confined browser.",
      )
    }
    allowedTargets = configured
    scopeAuthorization = "operator-allowlist"
  } else {
    // Documented legacy behaviour for an unconfigured scope: the engagement
    // target is the only stated intent, so its host:port is the entry. This
    // is labelled as target-derived, never as an operator grant, and an
    // override cannot widen a configured operator entry because that branch
    // above never reaches here.
    allowedTargets = dedupe([hostEntryFor(origin)])
    scopeAuthorization = "unconfigured-target"
  }

  return {
    engagementId: id,
    target: wanted,
    origin: originKey(origin),
    mode: "allowlist",
    allowedTargets,
    blockedTargets: blocked,
    strict,
    authorization: scopeAuthorization,
    targetSource,
    tunnelGrant,
  }
}

export interface ManagedBrowserOptions {
  engagementId: string
  target: string
  targetSource?: "engagement" | "override"
  headless?: boolean
  /** Isolated journal for tests or per-run storage. */
  journalPath?: string
  runRoot?: string
  workersDir?: string
  pythonPath?: string
  timeoutMs?: number
}

export interface ManagedBrowser {
  engine: PlaywrightEngine
  /** `null` only when the platform offers no boundary and the run is not strict. */
  session: ConfinedBrowserSession | null
  scope: ResolvedBrowserScope
  /** Idempotent: closes the engine and stops the supervisor. */
  stop(): Promise<void>
}

/**
 * Open the browser for an engagement.
 *
 * A platform without a boundary falls back to the engine's request guard only
 * when strict mode is *off*; that fallback is never reported as confined. Once
 * a boundary was attempted, a failure is never downgraded: the caller sees the
 * attestation error and the run refuses.
 */
export async function openManagedBrowser(
  options: ManagedBrowserOptions,
): Promise<ManagedBrowser> {
  const scope = resolveBrowserScope(options.engagementId, options.target, {
    targetSource: options.targetSource,
  })
  let session: ConfinedBrowserSession | null = null
  try {
    session = await startBrowserEgress({
      engagementId: scope.engagementId,
      allowedTargets: scope.allowedTargets,
      blockedTargets: scope.blockedTargets,
      mode: scope.mode,
      journalPath: options.journalPath,
      runRoot: options.runRoot,
      workersDir: options.workersDir,
      pythonPath: options.pythonPath,
      timeoutMs: options.timeoutMs,
    })
  } catch (error) {
    if (!(error instanceof BrowserEgressUnsupportedError) || scope.strict) throw error
    // Non-strict runs keep working on platforms without a Chromium boundary,
    // but only under the request guard; the capability report stays PARTIAL or
    // UNSUPPORTED and this session is never called confined.
    console.warn(
      `[argus] browser egress boundary unavailable: ${error.message}; ` +
        "continuing unconfined because strict egress is not enabled",
    )
  }

  const engine = new PlaywrightEngine({
    allowedTargets: scope.allowedTargets,
    mode: "enforce",
    confined: session ?? undefined,
    // Verifiers close and relaunch the browser between steps; the wrapper, not
    // the engine, stops the attested session.
    confinedLifetime: "external",
  })

  let stopped = false
  const stop = async () => {
    if (stopped) return
    stopped = true
    try {
      await engine.close()
    } catch (error) {
      console.warn(`[argus] browser close failed: ${String(error)}`)
    }
    if (session) {
      try {
        await session.stop()
      } catch (error) {
        console.warn(`[argus] confined session stop failed: ${String(error)}`)
      }
    }
  }

  return { engine, session, scope, stop }
}

/** Run `work` with a managed browser, stopping it on every exit path. */
export async function withManagedBrowser<T>(
  options: ManagedBrowserOptions,
  work: (browser: ManagedBrowser) => Promise<T>,
): Promise<T> {
  const browser = await openManagedBrowser(options)
  try {
    return await work(browser)
  } finally {
    await browser.stop()
  }
}
