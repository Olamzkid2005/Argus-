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
import { startBrowserEgress, type ConfinedBrowserSession } from "./egress-bridge"
import {
  originKey,
  parseOrigin,
  parseScopeRule,
  type ParsedOrigin,
} from "./scope-guard"
import { cidrMatches } from "../shared/ip-cidr"
import { browserSlotLimiter } from "./slots"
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
  /** Authorization window propagated to the supervisor; "" means none configured. */
  policyExpiresAt: string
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
  // IPv6 literals are stored bracketed by the URL parser but may be written
  // either way in a scope entry; compare the address, not the brackets.
  const bare = (value: string) =>
    value.startsWith("[") && value.endsWith("]") ? value.slice(1, -1) : value
  let hostMatches = bare(ruleHost).toLowerCase() === bare(host).toLowerCase()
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

  // The authorization window is part of the grant: an expired policy refuses
  // the browser even when the allowlist would still match.
  const policyExpiresAt = (config.scope?.expires_at ?? "").trim()
  if (policyExpiresAt) {
    const expires = Date.parse(policyExpiresAt)
    if (!Number.isFinite(expires)) {
      throw new BrowserEgressScopeError(
        "the operator scope expiry is not a valid timestamp; refusing the browser",
      )
    }
    if (expires <= Date.now()) {
      throw new BrowserEgressScopeError(
        "the operator scope authorization window has closed; refusing the browser",
      )
    }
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
    policyExpiresAt,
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
  /** Authorization expiry override for tests; production uses the resolved scope. */
  policyExpiresAt?: string
  /**
   * Non-production test opt-in for the Linux network-namespace backend.
   * Production engagement execution refuses it because renderer/filesystem
   * containment is not established on Linux.
   */
  allowNetworkOnlyBackend?: boolean
  /** How long to wait for a free slot under the queue policy. */
  slotTimeoutMs?: number
}

export interface ManagedBrowser {
  engine: PlaywrightEngine
  /** Always present: an engagement browser without a boundary is refused. */
  session: ConfinedBrowserSession
  scope: ResolvedBrowserScope
  /** The capacity reservation this session holds while it is open. */
  slotId: string
  /** Idempotent: closes the engine, stops the supervisor and frees the slot. */
  stop(): Promise<void>
  /** Revoke the confined session before freeing capacity. */
  revoke(reason?: string): Promise<void>
}

const liveBrowsers = new Map<string, Set<ManagedBrowser>>()

function registerLive(browser: ManagedBrowser): void {
  const engagementId = browser.scope.engagementId
  const peers = liveBrowsers.get(engagementId) ?? new Set<ManagedBrowser>()
  peers.add(browser)
  liveBrowsers.set(engagementId, peers)
}

function unregisterLive(browser: ManagedBrowser): void {
  const peers = liveBrowsers.get(browser.scope.engagementId)
  if (!peers) return
  peers.delete(browser)
  if (peers.size === 0) liveBrowsers.delete(browser.scope.engagementId)
}

/**
 * Invalidate live browsers whose resolved scope changed after a config refresh.
 *
 * Comparison uses the same resolver that opened the session. A session whose
 * target is no longer authorized, or whose mode/allowed/blocked/expiry changed,
 * is revoked through its supervisor before its capacity is released.
 */
export async function invalidateLiveBrowsers(reason = "the engagement browser policy changed"): Promise<number> {
  let invalidated = 0
  for (const peers of [...liveBrowsers.values()]) {
    for (const browser of [...peers]) {
      let next: ResolvedBrowserScope
      try {
        next = resolveBrowserScope(browser.scope.engagementId, browser.scope.target)
      } catch {
        await browser.revoke(reason).catch(() => {})
        invalidated += 1
        continue
      }
      const changed =
        next.mode !== browser.scope.mode ||
        next.policyExpiresAt !== browser.scope.policyExpiresAt ||
        JSON.stringify(next.allowedTargets) !== JSON.stringify(browser.scope.allowedTargets) ||
        JSON.stringify(next.blockedTargets) !== JSON.stringify(browser.scope.blockedTargets)
      if (changed) {
        await browser.revoke(reason).catch(() => {})
        invalidated += 1
      }
    }
  }
  return invalidated
}

/**
 * Open the browser for an engagement.
 *
 * There is no platform fallback and no non-strict unconfined path. Every
 * managed engagement browser must have a prepared, attested boundary; a
 * missing supervisor, unsupported platform, failed probe or failed
 * attestation is a refusal. Request routing alone is never accepted here.
 */
export async function openManagedBrowser(
  options: ManagedBrowserOptions,
): Promise<ManagedBrowser> {
  if (options.allowNetworkOnlyBackend && process.env.NODE_ENV === "production") {
    throw new BrowserEgressScopeError(
      "the network-only browser backend is a non-production test seam and is refused in production",
    )
  }
  const scope = resolveBrowserScope(options.engagementId, options.target, {
    targetSource: options.targetSource,
  })
  const lease = await browserSlotLimiter().acquire(
    scope.engagementId,
    options.slotTimeoutMs ?? 60_000,
  )
  let session: ConfinedBrowserSession
  try {
    session = await startBrowserEgress({
      engagementId: scope.engagementId,
      allowedTargets: scope.allowedTargets,
      blockedTargets: scope.blockedTargets,
      mode: scope.mode,
      policyExpiresAt: options.policyExpiresAt ?? scope.policyExpiresAt,
      allowNetworkOnly: options.allowNetworkOnlyBackend === true,
      journalPath: options.journalPath,
      runRoot: options.runRoot,
      workersDir: options.workersDir,
      pythonPath: options.pythonPath,
      timeoutMs: options.timeoutMs,
      slotId: lease.slotId,
    })
  } catch (error) {
    lease.release()
    throw error
  }

  let engine: PlaywrightEngine
  try {
    engine = new PlaywrightEngine({
      allowedTargets: scope.allowedTargets,
      mode: "enforce",
      confined: session,
      // Verifiers close and relaunch the browser between steps; the wrapper, not
      // the engine, stops the attested session.
      confinedLifetime: "external",
    })
  } catch (error) {
    // Do not leak a supervisor or a capacity reservation if engine setup fails.
    await session.stop().catch(() => {})
    lease.release()
    throw error
  }

  let stopped = false
  let released = false
  const releaseSlot = () => {
    if (released) return
    released = true
    lease.release()
  }
  const stop = async () => {
    if (stopped) return
    stopped = true
    await unregisterLive(managed)
    try {
      await engine.close()
    } catch (error) {
      console.warn(`[argus] browser close failed: ${String(error)}`)
    }
    try {
      await session.stop()
    } catch (error) {
      console.warn(`[argus] confined session stop failed: ${String(error)}`)
    } finally {
      // Capacity is only returned after the session's cleanup path has run.
      // A supervisor that refuses to stop has already been killed by
      // session.stop() after its own 5 s deadline.
      releaseSlot()
    }
  }

  const managed: ManagedBrowser = {
    engine,
    session,
    scope,
    slotId: lease.slotId,
    stop,
    async revoke(reason = "authorization was revoked") {
      if (stopped) return
      // Stopping the supervisor revokes the browser and proxy before stop()
      // releases the reservation, so capacity cannot be freed for a session
      // whose browser is still alive.
      try {
        await session.revoke(reason)
      } catch (error) {
        console.warn(`[argus] confined session revoke failed: ${String(error)}`)
      }
      await stop()
    },
  }
  registerLive(managed)
  return managed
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
