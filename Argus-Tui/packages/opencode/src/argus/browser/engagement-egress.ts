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
import { originKey, parseOrigin, type ParsedOrigin } from "./scope-guard"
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

  const scope = config.scope
  const mode = scope?.mode ?? "warn"
  const configured = scope?.allowed_targets ?? []
  const blocked = scope?.blocked_targets ?? []
  const policyExpiresAt = (scope?.expires_at ?? "").trim()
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

  if (validator.scopeConfigurationState === "configured" && mode === "allowlist") {
    if (!validator.isScopeAuthorized(wanted)) {
      throw new BrowserEgressScopeError(
        `the engagement target ${originKey(origin)} is not authorized by the ` +
          "operator's allowlist",
      )
    }
  }

  const strict = resolveStrictEgress().enabled
  // The target's own host:port entry is added only after the configured
  // allowlist (when there is one) has authorized the target above.
  const allowedTargets = dedupe([hostEntryFor(origin), ...configured])

  return {
    engagementId: id,
    target: wanted,
    origin: originKey(origin),
    mode: "allowlist",
    allowedTargets,
    blockedTargets: dedupe(blocked),
    policyExpiresAt,
    strict,
  }
}

export interface ManagedBrowserOptions {
  engagementId: string
  target: string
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
  const scope = resolveBrowserScope(options.engagementId, options.target)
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
