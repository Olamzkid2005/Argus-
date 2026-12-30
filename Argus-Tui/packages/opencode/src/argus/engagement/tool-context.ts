/**
 * Session-bound engagement identity for native tool runtime checks.
 *
 * Shell, webfetch and registry tools run inside a session. Their engagement
 * identity is the validated binding persisted in that session's metadata
 * (`session-binding.ts`), never the process-global run context, the
 * `ARGUS_ENGAGEMENT_ID` environment variable or the `run-engagement.json`
 * pointer. Child sessions inherit the binding when they are created, so the
 * same resolution gives a child agent its parent's engagement.
 */
import { Effect, Option } from "effect"
import { Session } from "@/session/session"
import type { SessionID } from "@/session/schema"
import { resolveSessionBinding, type SessionBindingStore } from "./session-binding"

/**
 * Outcome of resolving the session's engagement binding for one tool call.
 *
 * - `bound`: validated binding; telemetry and egress use this identity.
 * - `unbound`: ordinary session with no engagement; no security attribution.
 * - `invalid`: the session carries a binding that cannot be validated (missing
 *   store record, target mismatch, malformed metadata). Security operations
 *   must fail closed instead of attributing work to another engagement.
 */
export type ToolEgressIdentity =
  | { kind: "bound"; engagementId: string; target: string }
  | { kind: "unbound" }
  | { kind: "invalid"; error: string }

/** Resolve the session's validated engagement binding for a tool call. */
export function resolveToolEgressIdentity(sessionID: SessionID): Effect.Effect<ToolEgressIdentity> {
  return Effect.gen(function* () {
    const maybeService = yield* Effect.serviceOption(Session.Service)
    if (Option.isNone(maybeService)) {
      return {
        kind: "invalid",
        error: "no session context is available to resolve the engagement binding",
      } as const
    }
    const sessions = maybeService.value as unknown as SessionBindingStore
    return yield* resolveSessionBinding(sessions, sessionID).pipe(
      Effect.map(
        (binding): ToolEgressIdentity =>
          binding
            ? { kind: "bound", engagementId: binding.engagementId, target: binding.target }
            : { kind: "unbound" },
      ),
      Effect.catch((error) =>
        Effect.succeed({ kind: "invalid", error: error.message } as const),
      ),
    )
  })
}
