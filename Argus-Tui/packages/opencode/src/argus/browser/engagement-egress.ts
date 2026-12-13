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
  /** How long to wait for a free slot under the queue policy. */
  slotTimeoutMs?: number
}

export interface ManagedBrowser {
  engine: PlaywrightEngine
  /** `null` only when the platform offers no boundary and the run is not strict. */
  session: ConfinedBrowserSession | null
  scope: ResolvedBrowserScope
  /** The capacity reservation this session holds while it is open. */
  slotId: string
  /** Idempotent: closes the engine, stops the supervisor and frees the slot. */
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
  const scope = resolveBrowserScope(options.engagementId, options.target)
  const lease = await browserSlotLimiter().acquire(
    scope.engagementId,
    options.slotTimeoutMs ?? 60_000,
  )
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
      slotId: lease.slotId,
    })
  } catch (error) {
    if (!(error instanceof BrowserEgressUnsupportedError) || scope.strict) {
      lease.release()
      throw error
    }
    // Non-strict runs keep working on platforms without a Chromium boundary,
    // but only under the request guard; the capability report stays PARTIAL or
    // UNSUPPORTED and this session is never called confined.
    lease.release()
    console.warn(
      `[argus] browser egress boundary unavailable: ${error.message}; ` +
        "continuing unconfined because strict egress is not enabled",
    )
  }

  let engine: PlaywrightEngine
  try {
    engine = new PlaywrightEngine({
      allowedTargets: scope.allowedTargets,
      mode: "enforce",
      confined: session ?? undefined,
      // Verifiers close and relaunch the browser between steps; the wrapper, not
      // the engine, stops the attested session.
      confinedLifetime: "external",
    })
  } catch (error) {
    // Do not leak a supervisor or a capacity reservation if engine setup fails.
    if (session) await session.stop().catch(() => {})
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
    try {
      await engine.close()
    } catch (error) {
      console.warn(`[argus] browser close failed: ${String(error)}`)
    }
    try {
      if (session) await session.stop()
    } catch (error) {
      console.warn(`[argus] confined session stop failed: ${String(error)}`)
    } finally {
      // Capacity must be returned even when the supervisor refuses to stop.
      releaseSlot()
    }
  }

  return { engine, session, scope, slotId: lease.slotId, stop }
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
