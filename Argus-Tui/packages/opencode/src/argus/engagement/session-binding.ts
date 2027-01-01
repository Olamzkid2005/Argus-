/**
 * Session-bound engagement identity (Milestone 1).
 *
 * The authoritative engagement identity for a session is the binding persisted
 * in that session's own `Session.metadata` (`argus.engagement`). It is created
 * explicitly through the engagement lifecycle, validated against the stored
 * engagement record, and propagated to child/grandchild sessions by copying the
 * binding when the child is created.
 *
 * Deliberately NOT used as identity sources:
 *   - the process-global run context (`run-context.ts` `current`),
 *   - `ARGUS_ENGAGEMENT_ID` from the environment,
 *   - the on-disk `run-engagement.json` pointer.
 * Those are shared across sessions and/or survive restarts, so they can attach
 * a previous engagement to a new conversation.
 *
 * An ordinary OpenCode session has no binding and resolves to `undefined`; the
 * security tools refuse to run without one instead of falling back.
 */

import { Effect } from "effect"
import type { SessionID } from "@/session/schema"
import {
  createRunEngagement,
  lookupRunEngagement,
  type EngagementScopeSnapshot,
} from "./run-context"

/** Key under `Session.metadata` that holds the validated engagement binding. */
export const ENGAGEMENT_METADATA_KEY = "argus.engagement"

export type EngagementBindingSource = "freeform" | "assess" | "resume" | "inherit"

export interface EngagementBinding {
  engagementId: string
  target: string
  boundAt: number
  source: EngagementBindingSource
}

export class EngagementBindingError extends Error {
  constructor(message: string) {
    super(message)
    this.name = "EngagementBindingError"
  }
}

/** Structural slice of `Session.Service` this module needs. */
export interface SessionBindingStore {
  get(id: SessionID): Effect.Effect<{ metadata?: Record<string, unknown> }, unknown>
  setMetadata(input: { sessionID: SessionID; metadata: Record<string, any> }): Effect.Effect<void, unknown>
}

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const ENG_PATTERN = /^ENG-[a-z0-9]+-[a-z0-9]+$/i

/** Engagement ids we accept in session binding. Mirrors Python's format gate. */
export function isValidEngagementId(value: unknown): value is string {
  if (typeof value !== "string") return false
  const text = value.trim()
  return UUID_PATTERN.test(text) || ENG_PATTERN.test(text)
}

export function validateEngagementId(value: unknown, field = "engagementId"): string {
  if (typeof value !== "string") {
    throw new EngagementBindingError(`${field} must be a string`)
  }
  const text = value.trim()
  if (UUID_PATTERN.test(text)) return text.toLowerCase()
  if (ENG_PATTERN.test(text)) return text
  throw new EngagementBindingError(
    `${field} '${String(value)}' is not a UUID or ENG-<id>-<seq> engagement id`,
  )
}

/** Compare engagement targets by host[:port]; scheme/path differences are the same target. */
export function targetHost(value: unknown): string {
  const raw = typeof value === "string" ? value.trim() : ""
  if (!raw) return ""
  const withScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(raw) ? raw : `https://${raw}`
  try {
    const url = new URL(withScheme)
    const host = url.hostname.toLowerCase()
    const port = url.port ? `:${url.port}` : ""
    return `${host}${port}`
  } catch {
    return raw.toLowerCase()
  }
}

export function targetsMatch(a: unknown, b: unknown): boolean {
  const ha = targetHost(a)
  const hb = targetHost(b)
  if (!ha || !hb) return false
  return ha === hb
}

/** Hosts that serve the BB Arena CTF lobby, not a lab instance. */
const CTF_LOBBY_HOSTS = new Set(["ctf.blackboxarena.ai", "www.ctf.blackboxarena.ai"])

/**
 * Refuse the BB Arena CTF lobby page as a binding target.
 *
 * The lobby page is only where a lab is started. The lab link changes on every
 * Start, and a session binding is tied to one exact host. Binding the lobby
 * makes every tool call on the real instance host fail the target check.
 */
export function ctfLobbyTargetError(target: unknown): string | undefined {
  const host = targetHost(target).replace(/:\d+$/, "")
  if (!CTF_LOBBY_HOSTS.has(host)) return undefined
  return (
    `target '${String(target ?? "").trim()}' is the BB Arena CTF lobby page, not a lab instance. ` +
    "Open the Labs page with browse, start the lab, and pass the live instance URL " +
    "(https://<20-hex>.ctfbox.net/) as the target instead. If the lab host changed, start a new session."
  )
}

function asBindingError(error: unknown): EngagementBindingError {
  return error instanceof EngagementBindingError
    ? error
    : new EngagementBindingError(error instanceof Error ? error.message : String(error))
}

function normalizeSource(value: unknown): EngagementBindingSource {
  return value === "assess" || value === "resume" || value === "inherit" || value === "freeform"
    ? value
    : "freeform"
}

/**
 * Read a binding from session metadata.
 *
 * Absent key -> `undefined` (ordinary session). A present but malformed binding
 * throws: it must fail visibly, never silently behave like an unbound session.
 */
export function readEngagementBinding(metadata: unknown): EngagementBinding | undefined {
  if (!metadata || typeof metadata !== "object" || Array.isArray(metadata)) return undefined
  const raw = (metadata as Record<string, unknown>)[ENGAGEMENT_METADATA_KEY]
  if (raw === undefined || raw === null) return undefined
  if (typeof raw !== "object" || Array.isArray(raw)) {
    throw new EngagementBindingError(
      `session metadata '${ENGAGEMENT_METADATA_KEY}' must be an object`,
    )
  }
  const record = raw as Record<string, unknown>
  const engagementId = validateEngagementId(record.engagementId, "session engagement id")
  const target = typeof record.target === "string" ? record.target.trim() : ""
  if (!target) {
    throw new EngagementBindingError(
      `session engagement binding for ${engagementId} has no target`,
    )
  }
  const boundAt =
    typeof record.boundAt === "number" && Number.isFinite(record.boundAt) ? record.boundAt : 0
  return { engagementId, target, boundAt, source: normalizeSource(record.source) }
}

/** Metadata object that binds a child session to its parent's engagement. */
export function childEngagementMetadata(binding: EngagementBinding): Record<string, unknown> {
  const inherited: EngagementBinding = {
    engagementId: binding.engagementId,
    target: binding.target,
    boundAt: Date.now(),
    source: "inherit",
  }
  return { [ENGAGEMENT_METADATA_KEY]: inherited }
}

export function metadataWithBinding(
  metadata: Record<string, unknown> | undefined,
  binding: EngagementBinding,
): Record<string, unknown> {
  return { ...(metadata ?? {}), [ENGAGEMENT_METADATA_KEY]: binding }
}

// ── Validation cache ─────────────────────────────────────────────────
// Avoids a Python lookup on every tool call. This caches only the verdict
// ("this engagement exists with this target"); the identity itself always
// comes from the session binding.
//
// The cache is advisory and time-bounded (R13): an engagement can be deleted
// or have its target changed after the first validation, so a cached verdict
// is trusted only for VALIDATION_TTL_MS and then re-checked against the store.
const VALIDATION_TTL_MS = 30_000
const validated = new Map<string, { target: string; checkedAt: number; scope?: EngagementScopeSnapshot }>()
const scopeLookups = new Map<
  string,
  { result: EngagementScopeLookup; checkedAt: number }
>()
const creationLocks = new Map<string, Promise<{ engagementId: string; target: string }>>()

/** Result of resolving an engagement's effective scope from the store authority. */
export type EngagementScopeLookup =
  | { status: "found"; scope?: EngagementScopeSnapshot }
  | { status: "missing" }
  | { status: "unavailable"; error?: string }

export function resetSessionBindingCache(): void {
  validated.clear()
  scopeLookups.clear()
  creationLocks.clear()
}

function validateBindingRecord(binding: EngagementBinding): void {
  const cached = validated.get(binding.engagementId)
  if (cached && Date.now() - cached.checkedAt < VALIDATION_TTL_MS) {
    if (!targetsMatch(cached.target, binding.target)) {
      throw new EngagementBindingError(
        `session binding target '${binding.target}' does not match engagement ` +
          `${binding.engagementId} (target '${cached.target}')`,
      )
    }
    return
  }
  const record = lookupRunEngagement(binding.engagementId)
  if (!record.found) {
    // A stale positive verdict for an engagement that has since disappeared
    // must not survive: drop it and fail.
    validated.delete(binding.engagementId)
    const detail = record.error ? ` (${record.error})` : ""
    throw new EngagementBindingError(
      `engagement ${binding.engagementId} bound to this session does not exist in the store${detail}. ` +
        "Refusing to attribute work to a missing engagement.",
    )
  }
  // Missing-target: an engagement record with no target cannot confirm the
  // binding's claimed target; fail closed rather than accepting an unverifiable
  // association.
  const recordTarget = String(record.target ?? "").trim()
  if (!recordTarget) {
    validated.delete(binding.engagementId)
    throw new EngagementBindingError(
      `engagement ${binding.engagementId} has no recorded target in the store, so the binding ` +
        `target '${binding.target}' cannot be validated. Refusing the unverifiable binding.`,
    )
  }
  if (!targetsMatch(recordTarget, binding.target)) {
    validated.delete(binding.engagementId)
    throw new EngagementBindingError(
      `engagement ${binding.engagementId} is recorded for target '${recordTarget}', ` +
        `but the session binding says '${binding.target}'. Refusing the mismatch.`,
    )
  }
  validated.set(binding.engagementId, {
    target: recordTarget,
    checkedAt: Date.now(),
    ...(record.scope ? { scope: record.scope } : {}),
  })
  if (record.scope) {
    scopeLookups.set(binding.engagementId, {
      result: { status: "found", scope: record.scope },
      checkedAt: Date.now(),
    })
  }
}

/**
 * Resolve the effective scope for one engagement through the same Python
 * authority the MCP worker uses (`resolve_effective_scope`). Results are
 * cached with the session-binding validation TTL.
 *
 * `missing` means the store has no such engagement; `unavailable` means the
 * lookup itself failed (a missing/fake interpreter, corrupt store response, …).
 * A found record whose helper omitted the scope snapshot returns `found`
 * without `scope`: callers must fail closed, not fall back to process env.
 */
export function lookupEngagementScope(engagementId: string): EngagementScopeLookup {
  const id = String(engagementId ?? "").trim()
  if (!id) return { status: "unavailable", error: "engagement id is required" }
  const cached = scopeLookups.get(id)
  if (cached && Date.now() - cached.checkedAt < VALIDATION_TTL_MS) return cached.result
  const entry = validated.get(id)
  if (entry && Date.now() - entry.checkedAt < VALIDATION_TTL_MS && entry.scope) {
    const result: EngagementScopeLookup = { status: "found", scope: entry.scope }
    scopeLookups.set(id, { result, checkedAt: Date.now() })
    return result
  }
  const record = lookupRunEngagement(id)
  let result: EngagementScopeLookup
  if (record.found) {
    result = { status: "found", ...(record.scope ? { scope: record.scope } : {}) }
    validated.set(id, {
      target: record.target ?? "",
      checkedAt: Date.now(),
      ...(record.scope ? { scope: record.scope } : {}),
    })
  } else if (record.error) {
    result = { status: "unavailable", error: record.error }
  } else {
    result = { status: "missing" }
  }
  scopeLookups.set(id, { result, checkedAt: Date.now() })
  return result
}

function loadSessionMetadata(
  sessions: SessionBindingStore,
  sessionID: SessionID,
  action: string,
): Effect.Effect<Record<string, unknown> | undefined, EngagementBindingError> {
  return sessions.get(sessionID).pipe(
    Effect.map((session) => session.metadata),
    Effect.mapError((cause) => new EngagementBindingError(`${action}: cannot load session ${sessionID}: ${cause}`)),
  )
}

/**
 * Resolve the validated binding for a session, or `undefined` when the session
 * is not part of a security engagement (ordinary OpenCode conversation).
 */
export function resolveSessionBinding(
  sessions: SessionBindingStore,
  sessionID: SessionID,
): Effect.Effect<EngagementBinding | undefined, EngagementBindingError> {
  return Effect.gen(function* () {
    const metadata = yield* loadSessionMetadata(sessions, sessionID, "resolveSessionBinding")
    const binding = yield* Effect.try({
      try: () => readEngagementBinding(metadata),
      catch: asBindingError,
    })
    if (!binding) return undefined
    yield* Effect.try({
      try: () => validateBindingRecord(binding),
      catch: asBindingError,
    })
    return binding
  })
}

function writeBinding(
  sessions: SessionBindingStore,
  sessionID: SessionID,
  binding: EngagementBinding,
): Effect.Effect<EngagementBinding, EngagementBindingError> {
  return Effect.gen(function* () {
    const metadata = yield* loadSessionMetadata(sessions, sessionID, "bindSessionEngagement")
    yield* sessions
      .setMetadata({ sessionID, metadata: metadataWithBinding(metadata, binding) })
      .pipe(
        Effect.mapError(
          (cause) => new EngagementBindingError(`cannot persist engagement binding for ${sessionID}: ${cause}`),
        ),
      )
    validated.set(binding.engagementId, { target: binding.target, checkedAt: Date.now() })
    scopeLookups.delete(binding.engagementId)
    return binding
  })
}

/**
 * Explicitly bind an existing, validated engagement to a session.
 *
 * Refuses to replace a different existing binding: a session must not be
 * silently rebound to another engagement.
 */
export function bindSessionEngagement(
  sessions: SessionBindingStore,
  sessionID: SessionID,
  input: { engagementId: string; target?: string; source?: EngagementBindingSource },
): Effect.Effect<EngagementBinding, EngagementBindingError> {
  return Effect.gen(function* () {
    const engagementId = yield* Effect.try({
      try: () => validateEngagementId(input.engagementId, "engagementId"),
      catch: asBindingError,
    })
    const explicitTarget = typeof input.target === "string" ? input.target.trim() : ""
    const explicitLobbyError = ctfLobbyTargetError(explicitTarget)
    if (explicitLobbyError) {
      return yield* Effect.fail(new EngagementBindingError(explicitLobbyError))
    }
    const record = lookupRunEngagement(engagementId)
    if (!record.found) {
      return yield* Effect.fail(
        new EngagementBindingError(
          `engagement ${engagementId} does not exist in the store` +
            (record.error ? ` (${record.error})` : "") +
            "; refusing to bind a session to it.",
        ),
      )
    }
    // The store's target is the only authority. A caller-supplied target may
    // confirm a binding but must never substitute for a missing stored target:
    // otherwise a record with no target could be bound to any target the caller
    // names, and the positive cache would then launder that verdict.
    const recordTarget = String(record.target ?? "").trim()
    if (!recordTarget) {
      return yield* Effect.fail(
        new EngagementBindingError(
          `engagement ${engagementId} has no recorded target in the store; ` +
            "a caller-supplied target cannot substitute for it. Refusing the binding.",
        ),
      )
    }
    const recordLobbyError = ctfLobbyTargetError(recordTarget)
    if (recordLobbyError) {
      return yield* Effect.fail(new EngagementBindingError(recordLobbyError))
    }
    if (explicitTarget && !targetsMatch(explicitTarget, recordTarget)) {
      return yield* Effect.fail(
        new EngagementBindingError(
          `engagement ${engagementId} is recorded for target '${recordTarget}', not '${explicitTarget}'`,
        ),
      )
    }
    const target = recordTarget
    const existing = yield* resolveSessionBinding(sessions, sessionID)
    if (existing) {
      if (existing.engagementId !== engagementId) {
        return yield* Effect.fail(
          new EngagementBindingError(
            `session ${sessionID} is already bound to engagement ${existing.engagementId}; ` +
              `refusing to rebind it to ${engagementId}`,
          ),
        )
      }
      return existing
    }
    const binding: EngagementBinding = {
      engagementId,
      target,
      boundAt: Date.now(),
      source: input.source ?? "freeform",
    }
    return yield* writeBinding(sessions, sessionID, binding)
  })
}

/**
 * Resolve the session's engagement, or open and bind one for `target` when the
 * session has none yet (free-flow security work start).
 *
 * Fails explicitly when a target is required but absent, when the requested
 * target does not match the session's engagement, or when the engagement store
 * cannot open an engagement.
 */
export function ensureSessionBinding(
  sessions: SessionBindingStore,
  sessionID: SessionID,
  target?: string,
): Effect.Effect<EngagementBinding, EngagementBindingError> {
  return Effect.gen(function* () {
    const wanted = typeof target === "string" ? target.trim() : ""
    const existing = yield* resolveSessionBinding(sessions, sessionID)
    if (existing) {
      if (wanted && !targetsMatch(existing.target, wanted)) {
        return yield* Effect.fail(
          new EngagementBindingError(
            `this session is bound to engagement ${existing.engagementId} for target '${existing.target}'; ` +
              `refusing to attribute target '${wanted}' to it. Open a new session for a different target.`,
          ),
        )
      }
      return existing
    }
    if (!wanted) {
      return yield* Effect.fail(
        new EngagementBindingError(
          `this session is not bound to a security engagement. Pass a target to open one, ` +
            "or start a dedicated workflow with /assess.",
        ),
      )
    }
    // Free-form binding must name the live lab instance, never the lobby page.
    const lobbyError = ctfLobbyTargetError(wanted)
    if (lobbyError) {
      return yield* Effect.fail(new EngagementBindingError(lobbyError))
    }
    const key = String(sessionID)
    let pending = creationLocks.get(key)
    if (!pending) {
      pending = Promise.resolve()
        .then(() => {
          const created = createRunEngagement(wanted)
          if (!created) {
            throw new EngagementBindingError(`could not open an engagement for target '${wanted}'`)
          }
          return created
        })
        .finally(() => {
          creationLocks.delete(key)
        })
      creationLocks.set(key, pending)
    }
    const created = yield* Effect.tryPromise({
      try: () => pending!,
      catch: asBindingError,
    })
    // The creation lock is keyed by session, so a concurrent request for a
    // different target can await a promise created for the first target. Never
    // bind that engagement to the wrong target.
    if (wanted && !targetsMatch(created.target, wanted)) {
      return yield* Effect.fail(
        new EngagementBindingError(
          `concurrent engagement binding for this session created target '${created.target}'; ` +
            `refusing to attribute target '${wanted}' to it. Open a new session for a different target.`,
        ),
      )
    }
    // Another tool call in the same session may have bound while we waited for
    // the shared creation promise; re-resolve before writing.
    const raced = yield* resolveSessionBinding(sessions, sessionID)
    if (raced) {
      if (wanted && !targetsMatch(raced.target, wanted)) {
        return yield* Effect.fail(
          new EngagementBindingError(
            `this session is bound to engagement ${raced.engagementId} for target '${raced.target}'; ` +
              `refusing to attribute target '${wanted}' to it. Open a new session for a different target.`,
          ),
        )
      }
      return raced
    }
    const binding: EngagementBinding = {
      engagementId: created.engagementId,
      target: created.target,
      boundAt: Date.now(),
      source: "freeform",
    }
    return yield* writeBinding(sessions, sessionID, binding)
  })
}

/**
 * Validate a requested target against a session binding for a tool invocation.
 * Returns the explicit error message instead of attributing another target.
 */
export function targetMismatchError(
  binding: EngagementBinding,
  requested: unknown,
  tool: string,
): string | undefined {
  const target = typeof requested === "string" ? requested.trim() : ""
  if (!target) return undefined
  if (targetsMatch(binding.target, target)) return undefined
  return (
    `refusing ${tool}: target '${target}' does not match engagement ${binding.engagementId} ` +
    `bound to this session (target '${binding.target}'). ` +
    "Open a new session for a different target instead of attributing it to this engagement."
  )
}
